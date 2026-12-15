"""Pilot sizing (protocol 6.1 to 6.3).

Counts eligible events per host from the 24 h pilot exports and derives the
collection duration D = max(min_days, ceil(margin x min_benign_events / min(R_test, R_dev))).

No rule is ever run here: this module does not import the engine, so pilot data
of test hosts is only counted, never matched.
"""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any

from .benign import SPLITS, Denominator, Validity, classify, dedup_key, has_positive_control, lower_keys
from .datasets import DatasetError, DatasetIntegrityError, iter_events, sha256_file
from .safeio import load_yaml_file


def _short_name(value: Any) -> str:
    """Host name without domain, lower case: the exporter gives WS01 and WS01.corp.example
    one token, so they are one host here too."""
    return str(value or "").strip().split(".", 1)[0].lower()


@dataclass
class PilotHost:
    host: str
    split: str
    path: Path
    sha256: str
    hours: Fraction


def load_pilot_manifest(path: str | Path) -> list[PilotHost]:
    data = load_yaml_file(path)
    if not isinstance(data, dict) or not isinstance(data.get("hosts"), list):
        raise DatasetError(f"{path}: a pilot manifest needs a hosts list")
    data_dir = Path(data.get("data_dir", "data/pilot"))
    hosts = []
    for entry in data["hosts"]:
        name = str(entry["host"])
        if entry.get("split") not in SPLITS:
            raise DatasetError(f"pilot host {name}: split must be one of {SPLITS}")
        hours = Fraction(str(entry.get("hours", 24)))
        if hours <= 0:
            raise DatasetError(f"pilot host {name}: hours must be > 0")
        sha = str(entry["sha256"]).lower()
        if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            raise DatasetError(f"pilot host {name}: sha256 is not a 64-char hex digest")
        hosts.append(PilotHost(name, entry["split"], data_dir / entry["file"], sha, hours))
    if len({h.host.lower() for h in hosts}) != len(hosts):
        raise DatasetError("pilot manifest lists the same host twice")
    return hosts


def _count_host(host: PilotHost, denom: Denominator, processes: tuple[str, ...]) -> dict[str, Any]:
    if not host.path.exists():
        raise DatasetError(f"pilot host {host.host}: {host.path} not found")
    actual = sha256_file(host.path)
    if actual != host.sha256:
        raise DatasetIntegrityError(f"pilot host {host.host}: SHA-256 mismatch, expected {host.sha256}, got {actual}")
    seen: set[tuple[str, int]] = set()
    eligible: list[dict[str, Any]] = []
    candidates = invalid = 0
    access: Counter[str] = Counter()
    other: Counter[str] = Counter()
    own = _short_name(host.host)
    for event in iter_events(host.path):
        name = _short_name(lower_keys(event).get("computer"))
        if name and name != own:
            # Not this host's event (protocol 4.1: it must come from the host itself), for
            # example the Sysmon history a clone inherits from its source host.
            other[name] += 1
            continue
        reason = classify(event, denom)
        if reason not in ("other_event_id", "other_channel", "non_lsass_target"):
            candidates += 1
        if reason == "invalid_base_fields":
            invalid += 1
        if reason is not None:
            continue
        key = dedup_key(event)
        if key in seen:
            continue
        seen.add(key)
        eligible.append(event)
        access[str(event.get("GrantedAccess") or event.get("grantedaccess")).lower()] += 1
    rate = Fraction(len(eligible)) * 24 / host.hours
    return {
        "host": host.host, "split": host.split, "hours": float(host.hours), "eligible": len(eligible),
        "rate_per_24h": rate, "lsass_candidates": candidates, "invalid": invalid,
        "positive_control": has_positive_control(eligible, processes),
        "top_access": access.most_common(3),
        "other_host": sum(other.values()), "other_hosts": sorted(other),
    }


def size_pilot(cfg: dict[str, Any], manifest: str | Path) -> dict[str, Any]:
    denom, val = Denominator.from_config(cfg), Validity.from_config(cfg)
    sizing = cfg.get("sizing") or {}
    margin = Fraction(str(sizing.get("margin", 1.2)))
    min_days, max_days = int(sizing.get("min_days", 7)), int(sizing.get("max_days", 30))
    target = int(cfg["thresholds"]["min_benign_events"])

    hosts = [_count_host(h, denom, val.positive_control_processes) for h in load_pilot_manifest(manifest)]
    groups = {s: [h for h in hosts if h["split"] == s] for s in SPLITS}
    rates = {s: sum((h["rate_per_24h"] for h in groups[s]), Fraction(0)) for s in SPLITS}

    reasons = []
    candidates = sum(h["lsass_candidates"] for h in hosts)
    invalid = sum(h["invalid"] for h in hosts)
    if candidates and invalid / candidates > val.max_invalid_share:
        reasons.append(f"{invalid / candidates:.1%} of EID {denom.event_id} LSASS events have invalid base fields "
                       f"(> {val.max_invalid_share:.0%})")
    if not any(h["positive_control"] for h in hosts):
        reasons.append("positive control absent: no eligible access by " + ", ".join(val.positive_control_processes))
    if rates["test"] > 0:
        for h in groups["test"]:
            share = h["rate_per_24h"] / rates["test"]
            if share > Fraction(str(val.max_host_share)):
                reasons.append(f"test host {h['host']} provides {float(share):.1%} of R_test "
                               f"(> {val.max_host_share:.0%})")

    undetermined = []
    for split in ("dev", "test"):
        if not groups[split]:
            undetermined.append(f"no {split} host in the pilot")
        elif rates[split] == 0:
            names = ", ".join(h["host"] for h in groups[split])
            undetermined.append(f"R_{split} = 0 (no eligible event on {split} hosts: {names})")

    days = None
    if not undetermined:
        days = max(min_days, math.ceil(margin * target / min(rates["dev"], rates["test"])))

    return {
        "hosts": hosts,
        "R_dev": rates["dev"], "R_test": rates["test"],
        "margin": margin, "target": target, "min_days": min_days, "max_days": max_days,
        "days": days, "undetermined": undetermined,
        "too_long": days is not None and days > max_days,
        "valid": not reasons, "invalid_reasons": reasons,
    }


def render_sizing(result: dict[str, Any]) -> str:
    out = ["Pilot sizing (counts only: no rule is run on pilot data)", "",
           "| Host | Split | Hours | Eligible | Per 24 h | Invalid share | Top GrantedAccess |",
           "| --- | --- | --- | --- | --- | --- | --- |"]
    for h in result["hosts"]:
        share = h["invalid"] / h["lsass_candidates"] if h["lsass_candidates"] else 0
        top = ", ".join(f"{a} ({c})" for a, c in h["top_access"]) or "-"
        out.append(f"| {h['host']} | {h['split']} | {h['hours']:g} | {h['eligible']} | "
                   f"{float(h['rate_per_24h']):.1f} | {share:.1%} | {top} |")
    notes = [f"{h['host']}: {h['other_host']} event(s) named after another host ({', '.join(h['other_hosts'])}) "
             "not counted; a clone keeps the Sysmon history of its source: check this export"
             for h in result["hosts"] if h["other_host"]]
    out += ["", *notes] if notes else []
    out += ["", (f"R_dev = {float(result['R_dev']):.1f} eligible events per 24 h, "
                f"R_test = {float(result['R_test']):.1f} eligible events per 24 h")]
    if result["undetermined"]:
        out.append("Duration cannot be determined: " + "; ".join(result["undetermined"]))
    else:
        low = min(result["R_dev"], result["R_test"])
        out.append(f"Duration D = max({result['min_days']}, ceil({float(result['margin']):g} x {result['target']} / "
                   f"{float(low):.1f})) = {result['days']} days")
        if result["too_long"]:
            out.append(f"D exceeds {result['max_days']} days: add dev or test hosts rather than extending, "
                       "and record the decision.")
    out.append("Pilot validity: " + ("OK" if result["valid"] else "INVALID: " + "; ".join(result["invalid_reasons"])))
    return "\n".join(out)


def sizing_exit_code(result: dict[str, Any]) -> int:
    """0 when D is determined on a valid pilot, 1 otherwise."""
    return 0 if result["days"] is not None and result["valid"] else 1
