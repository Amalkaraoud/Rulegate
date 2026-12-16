"""The decision engine: measure rule versions on frozen inputs and decide.

Two entry points:

* ``evaluate_rules``: absolute checks for each rule (validity, silence on labelled
  scenarios, ``must_not_alert``, scenario recall with exact bounds, benign false-positive
  rate with exact bounds).
* ``compare_rules``: the differential gate between a baseline and a candidate version
  of one rule (lost and new scenarios, new ``must_not_alert`` violations, new benign
  alerts), plus the candidate's absolute checks as context. A rule with no baseline
  version is judged on its absolute checks (``gate.new_rule: absolute``, the default
  since 0.4).

Every check returns a ``Verdict``; the overall verdict is the worst gating check.
Decision policy (docs/METHODOLOGY.md, "Decision policy"): PASS only when the data are
sufficient and every check passes; FAIL when the rule is silent on every applicable
labelled scenario, breaks a mandatory check (``must_not_alert``) or exceeds the
false-positive budget on its lower bound; INCONCLUSIVE when the data are missing,
unrepresentative or too uncertain; ERROR when the rule, the configuration, the data or the
run is invalid. A check that has nothing to look at is INCONCLUSIVE, never PASS.
Measurements and verdicts are kept separate in the result so a reader can always see
what a verdict rests on (docs/METHODOLOGY.md).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import itertools
import json
import os
import subprocess
import time
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sigma.collection import SigmaCollection
from sigma.rule import SigmaRule

from . import __version__
from .benign import Denominator, event_time, lower_keys
from .corpora import (
    BenignCorpus,
    check_benign_splits,
    host_key,
    load_jsonl_corpus,
    load_public_corpus,
    load_public_manifest,
    short_host,
)
from .datasets import DatasetError, Scenario, cached_path, check_scenario_splits, iter_events, load_manifest
from .engine import EVENT_KEY, SYSMON_CHANNEL, load_events, make_backend, run_rule
from .evtxio import ReadReport
from .fields import FieldReport, check_rule_fields
from .metrics import concentration, matches
from .safeio import MAX_YAML_BYTES, check_yaml_text, decode_utf8, read_text_limited
from .stats import clopper_pearson, events_needed, overdispersion, rate_bounds
from .verdict import POLICIES, Verdict, exit_code, worst

REPORT_SCHEMA = "rulegate.report/1"

DEFAULTS: dict[str, Any] = {
    "confidence": 0.95,
    "inconclusive_policy": "strict",
    "recall": {"min": 0.85, "unit": "cluster", "split": "heldout"},
    "must_not_alert": {"max": 0},
    "regression": {"max_lost": 0},
    "fp": {"budget_per_10k": 2.0, "min_hosts": 3, "max_host_share": 0.5, "group_window_s": 60,
           "max_new_alerts": 0},
    # A rule with no baseline version (added in the change under review). "absolute" (default
    # since 0.4): the candidate's own absolute checks gate the change, because a comparison with
    # nothing carries no evidence. "differential": compare against an empty baseline (the 0.3
    # default, kept for compatibility: a new rule that alerts on nothing passes it).
    "new_rule": "absolute",
}

NEW_RULE_POLICIES = ("differential", "absolute")

# Sigma statuses that take a rule out of service: SIEM conversion pipelines and SigmaHQ tooling
# skip them, so setting one disables the detection while the file stays in place.
DISABLED_STATUSES = ("deprecated", "unsupported")


class GateError(Exception):
    """Invalid configuration or input: the run cannot produce a trustworthy verdict."""


# --- configuration --------------------------------------------------------------------

def gate_settings(cfg: dict[str, Any]) -> dict[str, Any]:
    """Merge rulegate.yaml's ``gate`` section over the defaults (v0.2 thresholds honoured)."""
    raw = dict(cfg.get("gate") or {})
    th = cfg.get("thresholds") or {}
    out: dict[str, Any] = {k: (dict(v) if isinstance(v, dict) else v) for k, v in DEFAULTS.items()}
    if "recall_min" in th:
        out["recall"]["min"] = float(th["recall_min"])
    if "fp_per_10k_max" in th:
        out["fp"]["budget_per_10k"] = float(th["fp_per_10k_max"])
    for key, value in raw.items():
        if key not in DEFAULTS:
            raise GateError(f"unknown gate setting {key!r}; known: {', '.join(DEFAULTS)}")
        if isinstance(DEFAULTS[key], dict):
            if not isinstance(value, dict):
                raise GateError(f"gate.{key} must be a mapping")
            unknown = set(value) - set(DEFAULTS[key])
            if unknown:
                raise GateError(f"unknown gate.{key} setting(s): {', '.join(sorted(unknown))}")
            out[key].update(value)
        else:
            out[key] = value
    if out["inconclusive_policy"] not in POLICIES:
        raise GateError(f"gate.inconclusive_policy must be one of {', '.join(POLICIES)}")
    if out["new_rule"] not in NEW_RULE_POLICIES:
        raise GateError(f"gate.new_rule must be one of {', '.join(NEW_RULE_POLICIES)}")
    if out["recall"]["unit"] not in ("cluster", "scenario"):
        raise GateError("gate.recall.unit must be cluster or scenario")
    if out["recall"]["split"] not in ("heldout", "dev"):
        raise GateError("gate.recall.split must be heldout or dev")
    if not 0 < float(out["recall"]["min"]) <= 1:
        raise GateError("gate.recall.min must be in (0, 1]")
    if float(out["fp"]["budget_per_10k"]) <= 0:
        raise GateError("gate.fp.budget_per_10k must be positive")
    if not 0.5 <= float(out["confidence"]) < 1:
        raise GateError("gate.confidence must be in [0.5, 1)")
    return out


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# --- rules ----------------------------------------------------------------------------

@dataclass
class RuleVersion:
    label: str
    source: str  # file path or "<ref>:<path>"
    text: str | None
    sha256: str | None = None
    title: str | None = None
    rule_id: str | None = None
    level: str | None = None
    sigma_status: str | None = None  # the rule's own ``status`` field (experimental, deprecated...)
    tags: list[str] = field(default_factory=list)
    queries: list[str] = field(default_factory=list)
    fields: FieldReport | None = None
    error: str | None = None
    absent: bool = False  # the file does not exist in this version (new or deleted rule)

    @property
    def event_id(self) -> int | None:
        return self.fields.event_id if self.fields else None

    @property
    def usable(self) -> bool:
        return not self.error and not self.absent

    @property
    def disabled(self) -> bool:
        """The rule declares a status that takes it out of service (``deprecated``, ``unsupported``)."""
        return self.sigma_status in DISABLED_STATUSES

    @property
    def status(self) -> str:
        """``absent`` (no such file in this version), ``invalid`` (present but unusable) or ``valid``."""
        if self.absent:
            return "absent"
        return "invalid" if self.error else "valid"

    def describe(self) -> dict[str, Any]:
        return {"label": self.label, "source": self.source, "sha256": self.sha256, "title": self.title,
                "id": self.rule_id, "level": self.level, "sigma_status": self.sigma_status,
                "tags": self.tags, "absent": self.absent,
                "status": self.status,
                "error": self.error, "fields": self.fields.as_dict() if self.fields else None,
                "queries": self.queries}


def load_rule_version(label: str, source: str, text: str | None,
                      extra_fields: Iterable[str] = ()) -> RuleVersion:
    """Parse, validate and convert one rule version. Problems are recorded, never raised."""
    version = RuleVersion(label, source, text)
    if text is None:
        version.absent = True
        return version
    version.sha256 = _sha(text)
    try:
        check_yaml_text(text, source=source)  # untrusted rule: no aliases, bounded size
        collection = SigmaCollection.from_yaml(text)
        rules = [r for r in collection.rules if isinstance(r, SigmaRule)]
        if len(rules) != 1 or len(collection.rules) != 1:
            raise GateError(f"expected exactly one Sigma rule, found {len(collection.rules)} "
                            "(correlation and multi-document rules are not supported)")
        rule = rules[0]
        version.title = rule.title
        version.rule_id = str(rule.id) if rule.id else None
        version.level = str(rule.level) if rule.level else None
        version.sigma_status = str(rule.status).lower() if rule.status else None
        version.tags = sorted(str(t).lower() for t in rule.tags)
        version.fields = check_rule_fields(rule, extra_fields)
        if version.fields.errors:
            version.error = "; ".join(version.fields.errors)
            return version
        version.queries = make_backend().convert(collection)
        if not version.queries:
            version.error = "the backend produced no query"
    except Exception as exc:  # noqa: BLE001 # any parse or conversion problem is an ERROR verdict
        version.error = f"{type(exc).__name__}: {exc}"
    return version


def read_rule_file(path: str | Path) -> str | None:
    p = Path(path)
    return read_text_limited(p) if p.is_file() else None


def read_rule_at_ref(ref: str, path: str | Path, repo: str | Path = ".") -> str | None:
    """Rule text at a Git revision, or None if the file does not exist there.

    Only a path that Git reports as absent from the revision's tree returns None (a new
    rule). Every other failure (unknown revision, unreadable object, corrupt or partial
    clone, a directory at that path) raises ``GateError``: an error must never be read
    as "no baseline", because a comparison with nothing can PASS.
    """
    if not ref or ref.startswith("-"):  # never let a revision be read as a git option
        raise GateError(f"invalid Git revision {ref!r}")
    repo_path = Path(repo)
    # Git prints paths in UTF-8 on every platform; the locale code page (cp1252 on many Windows
    # machines) would garble a non-ASCII folder name and break the relative path below.
    top = subprocess.run(["git", "-C", str(repo_path), "rev-parse", "--show-toplevel"],
                         capture_output=True, text=True, encoding="utf-8", check=False)
    if top.returncode != 0:
        raise GateError(f"{repo_path} is not a Git work tree: {top.stderr.strip()}")
    root = Path(top.stdout.strip())
    rel = Path(path).resolve().relative_to(root.resolve()).as_posix()
    check = subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
                           capture_output=True, text=True, encoding="utf-8", check=False)
    if check.returncode != 0:
        raise GateError(f"unknown Git revision {ref!r}")
    listed = subprocess.run(["git", "-C", str(root), "ls-tree", "-z", f"{ref}^{{commit}}", "--", rel],
                            capture_output=True, text=True, encoding="utf-8", check=False)
    if listed.returncode != 0:
        raise GateError(f"git ls-tree failed for {ref}:{rel}: {listed.stderr.strip() or listed.returncode}")
    entries = [e for e in listed.stdout.split("\0") if e]
    if not entries:
        return None  # the only case that means "no baseline": Git lists no such path
    meta, _, listed_path = entries[0].partition("\t")
    parts = meta.split()
    if len(entries) != 1 or listed_path != rel or len(parts) != 3 or parts[1] != "blob":
        raise GateError(f"{ref}:{rel} is not a single file in that revision")
    shown = subprocess.run(["git", "-C", str(root), "cat-file", "blob", parts[2]],
                           capture_output=True, check=False)
    if shown.returncode != 0:
        raise GateError(f"cannot read {ref}:{rel} from Git: "
                        f"{shown.stderr.decode('utf-8', 'replace').strip() or shown.returncode}")
    if len(shown.stdout) > MAX_YAML_BYTES:
        raise GateError(f"{ref}:{rel}: {len(shown.stdout)} bytes exceeds the {MAX_YAML_BYTES}-byte limit")
    return decode_utf8(shown.stdout, source=f"{ref}:{rel}")


# --- attack scenarios -----------------------------------------------------------------

@dataclass
class LoadedScenario:
    scenario: Scenario
    events: list[dict[str, Any]]
    read: dict[str, Any]
    fields_present: set[str]
    events_total: int


def _in_scope(event: dict[str, Any], event_ids: set[int]) -> bool:
    ev = lower_keys(event)
    try:
        eid = int(ev["eventid"])
    except (KeyError, TypeError, ValueError):
        return False
    return eid in event_ids and str(ev.get("channel") or "").strip().lower() == SYSMON_CHANNEL.lower()


def load_scenarios(scenarios: list[Scenario], cache_dir: str | Path, event_ids: set[int]) -> list[LoadedScenario]:
    """Read every scenario file once, keeping the Sysmon events of the rules' event types."""
    loaded = []
    for s in scenarios:
        report = ReadReport(s.file)
        events: list[dict[str, Any]] = []
        total = 0
        fields_present: set[str] = set()
        for event in iter_events(cached_path(s, cache_dir), report):
            total += 1
            if _in_scope(event, event_ids):
                events.append(event)
                fields_present.update(k.lower() for k, v in event.items() if v not in (None, ""))
        read = report.as_dict() if s.file.lower().endswith(".evtx") else {"records": total}
        loaded.append(LoadedScenario(s, events, read, fields_present, total))
    return loaded


def _row_key(row: dict[str, Any]) -> str:
    """Identity of an alerted event within one loaded input (baseline and candidate run on the
    same connection). v0.3.0 used the row's JSON, which merged distinct events with equal fields."""
    return str(row[EVENT_KEY])


def _classify_alert(alert: dict[str, Any], s: Scenario) -> str:
    if any(matches(alert, c) for c in s.expected):
        return "expected"
    if any(matches(alert, c) for c in s.must_not_alert):
        return "must_not_alert"
    if any(matches(alert, c) for c in s.ambiguous):
        return "ambiguous"
    return "unexpected"


def measure_scenario(version: RuleVersion, ls: LoadedScenario, conn: Any) -> dict[str, Any]:
    alerts = run_rule(conn, version.source, version.queries)
    buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for a in alerts:
        buckets[_classify_alert(a, ls.scenario)].append(a)
    expected_events = sum(1 for e in ls.events if any(matches(e, c) for c in ls.scenario.expected))
    background_events = sum(1 for e in ls.events
                            if not any(matches(e, c) for c in ls.scenario.expected)
                            and any(matches(e, c) for c in ls.scenario.must_not_alert))
    missing_fields = sorted(f for f in (version.fields.fields if version.fields else [])
                            if f.lower() not in ls.fields_present and f.lower() not in ("eventid", "channel"))
    return {
        "id": ls.scenario.id,
        "detected": bool(buckets["expected"]),
        "alerts": len(alerts),
        "expected_alerts": len(buckets["expected"]),
        "must_not_alert_alerts": len(buckets["must_not_alert"]),
        "ambiguous_alerts": len(buckets["ambiguous"]),
        "unexpected_alerts": len(buckets["unexpected"]),
        "expected_events": expected_events,
        "must_not_alert_events": background_events,
        "fields_absent_from_data": missing_fields,
        "_violations": sorted(_row_key(a) for a in buckets["must_not_alert"]),
        "_unexpected_sample": [_brief(a) for a in buckets["unexpected"][:5]],
        "_violation_sample": [_brief(a) for a in buckets["must_not_alert"][:5]],
    }


def _brief(event: dict[str, Any]) -> dict[str, Any]:
    ev = lower_keys(event)
    return {k: ev.get(k.lower()) for k in ("Computer", "SourceImage", "TargetImage", "GrantedAccess",
                                           "UtcTime") if ev.get(k.lower()) is not None}


def scenario_info(ls: LoadedScenario) -> dict[str, Any]:
    s = ls.scenario
    expected_present = sum(1 for e in ls.events if any(matches(e, c) for c in s.expected))
    info = {"id": s.id, "split": s.split, "cluster": s.cluster, "source_type": s.source_type,
            "technique": s.technique, "sha256": s.sha256, "url": s.url, "manifest": s.manifest,
            "events_read": ls.events_total, "events_in_scope": len(ls.events),
            "expected_events_present": expected_present, "read": ls.read}
    info.update({k: str(v) for k, v in s.meta.items() if k in ("source", "license", "title", "label_source")})
    return info


# --- benign corpora --------------------------------------------------------------------

def _alert_groups(alerts: list[dict[str, Any]], window_s: float) -> int:
    """Alerts on one host with the same source image and access mask, chained within
    ``window_s`` seconds, count as one group (a proxy for one analyst ticket)."""
    keyed: dict[tuple[str, str, str], list[float]] = defaultdict(list)
    untimed = 0
    for a in alerts:
        ev = lower_keys(a)
        t = event_time(a)
        key = (host_key(a), str(ev.get("sourceimage") or "").lower(), str(ev.get("grantedaccess") or "").lower())
        if t is None:
            untimed += 1
            continue
        keyed[key].append(t.timestamp())
    groups = untimed
    for times in keyed.values():
        times.sort()
        groups += 1
        for prev, cur in itertools.pairwise(times):
            if cur - prev > window_s:
                groups += 1
    return groups


def measure_benign(version: RuleVersion, corpus: BenignCorpus, conn: Any) -> dict[str, Any]:
    alerts = run_rule(conn, version.source, version.queries)
    per_host_alerts = Counter(host_key(a) for a in alerts)
    return {"corpus": corpus.name, "alerts": len(alerts), "per_host_alerts": dict(per_host_alerts),
            "_keys": sorted(_row_key(a) for a in alerts), "_alerts": alerts}


def fp_check(alerts: int, per_host_alerts: dict[str, int], corpus: BenignCorpus,
             settings: dict[str, Any], groups: int) -> dict[str, Any]:
    fp = settings["fp"]
    conf = float(settings["confidence"])
    budget = float(fp["budget_per_10k"])
    n = corpus.n
    hosts = {h: (v["events"], per_host_alerts.get(h, 0)) for h, v in corpus.hosts.items()}
    stray = {h: a for h, a in per_host_alerts.items() if h not in corpus.hosts}
    phi = overdispersion(hosts)
    bounds = rate_bounds(alerts, n, phi, conf)
    hours = sum(v["hours"] for v in corpus.hosts.values())
    reasons: list[str] = []
    host_count = sum(1 for v in corpus.hosts.values() if v["events"] > 0)
    top_share = max((v["events"] / n for v in corpus.hosts.values()), default=0.0) if n else 0.0
    if n == 0:
        verdict = Verdict.INCONCLUSIVE
        reasons.append("no eligible benign event")
    elif bounds.lower_per_10k is not None and bounds.lower_per_10k > budget:
        verdict = Verdict.FAIL
        reasons.append(f"lower bound {bounds.lower_per_10k:.2f} per 10k exceeds the budget of {budget:g}")
        if corpus.category != "validated_benign":
            reasons.append(f"measured on {corpus.category} data: review the listed alerts")
    else:
        sufficient = True
        if bounds.upper_per_10k is None or bounds.upper_per_10k > budget:
            sufficient = False
            reasons.append(f"upper bound {bounds.upper_per_10k:.2f} per 10k is above the budget of {budget:g}; "
                           f"{events_needed(alerts, budget, conf):,} eligible events would be needed at this "
                           "alert count (without over-dispersion)")
        if host_count < int(fp["min_hosts"]):
            sufficient = False
            reasons.append(f"{host_count} host(s) < min_hosts {fp['min_hosts']}")
        if top_share > float(fp["max_host_share"]):
            sufficient = False
            reasons.append(f"one host holds {top_share:.0%} of eligible events (> {float(fp['max_host_share']):.0%})")
        if corpus.category != "validated_benign":
            sufficient = False
            reasons.append(f"{corpus.category} data cannot support PASS")
        if corpus.quality:  # incomplete or doubtful data may hide alerts: no PASS on it
            sufficient = False
            reasons.append("data-quality notes: " + "; ".join(corpus.quality))
        verdict = Verdict.PASS if sufficient else Verdict.INCONCLUSIVE
    return {
        "check": "false_positive_rate", "corpus": corpus.name, "category": corpus.category,
        "verdict": verdict.value, "reasons": reasons,
        "eligible_events": n, "alerts": alerts, "per_10k": bounds.per_10k,
        "lower_per_10k": bounds.lower_per_10k, "upper_per_10k": bounds.upper_per_10k,
        "overdispersion_phi": round(phi, 4), "budget_per_10k": budget,
        "hosts": host_count, "max_host_share": round(top_share, 4), "observed_hours": round(hours, 3),
        "alerts_per_host_day": round(alerts / (hours / 24), 3) if hours > 0 else None,
        "alert_groups": groups,
        "alerts_on_unlisted_hosts": stray,
        "events_needed_at_this_count": events_needed(alerts, budget, conf),
        "confidence": conf,
    }


def load_benign_corpora(cfg: dict[str, Any], split: str = "test") -> list[BenignCorpus]:
    """Public corpora listed under ``benign.public_manifests`` and the lab corpus, if any."""
    benign_cfg = cfg.get("benign") or {}
    check_benign_splits(cfg)
    denom = Denominator.from_config(cfg)
    cache = benign_cfg.get("public_cache_dir") or str(Path(cfg.get("cache_dir", "data/cache")) / "public")
    corpora = [load_public_corpus(load_public_manifest(m), cache, denom, split)
               for m in benign_cfg.get("public_manifests") or []]
    corpora += [load_jsonl_corpus(m, denom, split) for m in benign_cfg.get("jsonl_manifests") or []]
    names = Counter(c.name for c in corpora)
    if any(v > 1 for v in names.values()):
        raise GateError("two benign corpora share a name: " + ", ".join(n for n, v in names.items() if v > 1))
    if benign_cfg.get("manifests"):
        corpora.append(lab_corpus(cfg, split))
    return corpora


def lab_corpus(cfg: dict[str, Any], split: str = "test") -> BenignCorpus:
    """Adapt the lab collection (BENIGN_PROTOCOL.md) to the v0.3 corpus interface."""
    from .benign import build_corpus, load_benign_manifest
    datasets = [d for m in cfg["benign"]["manifests"] for d in load_benign_manifest(m)]
    corpus = build_corpus(datasets, cfg, split)
    out = BenignCorpus("lab", "validated_benign", split, "lab collection (BENIGN_PROTOCOL.md)", "private")
    out.events = list(corpus.eligible)
    for event in out.events:
        entry = out.hosts.setdefault(host_key(event), {"events": 0, "hours": 0.0})
        entry["events"] += 1
    for d in datasets:
        if d.split == split and not d.discarded and d.window is not None:
            entry = out.hosts.setdefault(short_host(d.host), {"events": 0, "hours": 0.0})
            entry["hours"] = round(entry["hours"] + (d.window[1] - d.window[0]).total_seconds() / 3600, 3)
    out.quality = [f"lab corpus validity: {r}" for r in corpus.invalid_reasons]
    out.fingerprint = hashlib.sha256("".join(sorted(d.sha256 for d in datasets)).encode()).hexdigest()
    return out


# --- checks ------------------------------------------------------------------------------

def applicable(row: dict[str, Any]) -> bool:
    """A measured scenario that can show detection: its expected events are in the data in scope."""
    return int(row.get("expected_events", 0)) > 0


def silence_check(results: list[dict[str, Any]], scenarios: dict[str, LoadedScenario]) -> dict[str, Any]:
    """FAIL when the rule raises no expected alert on any applicable labelled scenario.

    Every split and source type counts: silence on a correctly labelled fixture, dev or synthetic
    included, is a defect of the rule against that fixture (a detection there would prove little,
    so this check never stands for recall). Silence explained only by fields absent from the data
    is INCONCLUSIVE: the data cannot show what the rule would do.
    """
    rows = [r for r in results if applicable(r)]
    out: dict[str, Any] = {"check": "silence", "applicable": len(rows),
                           "detected": sum(1 for r in rows if r["detected"]),
                           "by_source": dict(Counter(scenarios[r["id"]].scenario.source_type for r in rows))}
    if not rows:
        return {**out, "verdict": Verdict.INCONCLUSIVE.value,
                "reasons": [("no labelled scenario with expected events in scope applies to this rule: "
                             "whether it detects anything cannot be shown")]}
    if out["detected"]:
        return {**out, "verdict": Verdict.PASS.value, "reasons": []}
    unexplained = sorted(r["id"] for r in rows if not r.get("fields_absent_from_data"))
    if not unexplained:
        fields = sorted({f for r in rows for f in r["fields_absent_from_data"]})
        return {**out, "verdict": Verdict.INCONCLUSIVE.value,
                "reasons": [(f"silent on all {len(rows)} applicable scenario(s), but each lacks field(s) the "
                             f"rule uses ({', '.join(fields)}): the data are not representative")]}
    return {**out, "verdict": Verdict.FAIL.value, "silent_on": unexplained,
            "reasons": [(f"no expected alert on any of the {len(rows)} applicable labelled scenario(s), "
                         f"although they hold the expected events: {', '.join(unexplained)}")]}


def recall_check(results: list[dict[str, Any]], scenarios: dict[str, LoadedScenario],
                 settings: dict[str, Any]) -> dict[str, Any]:
    rc = settings["recall"]
    split = rc["split"]
    conf = float(settings["confidence"])
    target = float(rc["min"])
    real = [r for r in results if scenarios[r["id"]].scenario.source_type == "public_attack"]
    # A scenario whose expected events are absent from the data in scope cannot be detected by
    # any rule, and one that lacks a field the rule reads cannot show what the rule would do:
    # counting either as a miss would blame the rule for a data defect. Both are left out whether
    # or not the rule alerted on them, so leaving them out cannot raise the measured recall.
    no_events = sorted(r["id"] for r in real if not applicable(r))
    no_fields = sorted(r["id"] for r in real if applicable(r) and r.get("fields_absent_from_data"))
    unusable = sorted(no_events + no_fields)
    rows = [r for r in real if r["id"] not in unusable and scenarios[r["id"]].scenario.split == split]
    out: dict[str, Any] = {"check": "recall", "split": split, "unit": rc["unit"], "min": target,
                           "confidence": conf, "not_applicable": unusable}
    note = []
    if no_events:
        note.append(f"{len(no_events)} labelled scenario(s) have no expected event in scope and are not "
                    "counted: " + ", ".join(no_events))
    if no_fields:
        note.append(f"{len(no_fields)} labelled scenario(s) lack a field the rule reads and are not "
                    "counted: " + ", ".join(no_fields))
    if not real:
        # Missing evidence is INCONCLUSIVE (0.3 reported ERROR): the rule and the data are valid.
        return {**out, "verdict": Verdict.INCONCLUSIVE.value,
                "reasons": [("no labelled public attack scenario applies to this rule: recall cannot be "
                             "measured (synthetic scenarios are never counted as evidence of detection)")]}
    if not rows:
        return {**out, "verdict": Verdict.INCONCLUSIVE.value,
                "reasons": [(f"no applicable {split} scenario; dev scenarios are tuning data and cannot "
                             "support a verdict"), *note]}
    k = sum(1 for r in rows if r["detected"])
    n = len(rows)
    clusters: dict[str, list[bool]] = defaultdict(list)
    for r in rows:
        clusters[scenarios[r["id"]].scenario.cluster].append(r["detected"])
    c = len(clusters)
    lb, ub = clopper_pearson(k, n, conf)
    k_eff = round(c * k / n)
    clb, cub = clopper_pearson(k_eff, c, conf)
    use_lb, use_ub = (clb, cub) if rc["unit"] == "cluster" else (lb, ub)
    reasons = []
    if use_lb >= target:
        verdict = Verdict.PASS
    elif use_ub < target:
        verdict = Verdict.FAIL
        reasons.append(f"upper bound {use_ub:.3f} < {target}")
    else:
        verdict = Verdict.INCONCLUSIVE
        reasons.append(f"lower bound {use_lb:.3f} < {target} <= upper bound {use_ub:.3f}: "
                       f"{n} scenarios in {c} clusters cannot establish recall >= {target}")
    if c < n:
        reasons.append(f"{n} scenarios come from {c} independent clusters; the scenario count "
                       "overstates the evidence")
    reasons += note
    return {**out, "verdict": verdict.value, "reasons": reasons, "detected": k, "scenarios": n,
            "recall": k / n, "lower": lb, "upper": ub, "clusters": c, "clusters_detected_eff": k_eff,
            "cluster_lower": clb, "cluster_upper": cub,
            "missed": sorted(r["id"] for r in rows if not r["detected"])}


def must_not_alert_check(results: list[dict[str, Any]], settings: dict[str, Any],
                         baseline: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    limit = int(settings["must_not_alert"]["max"])
    name = "must_not_alert" if baseline is None else "must_not_alert_regression"
    labelled = sum(int(r.get("must_not_alert_events", 0)) for r in results)
    if baseline is None:
        violations = {r["id"]: r["must_not_alert_alerts"] for r in results if r["must_not_alert_alerts"]}
        count = sum(violations.values())
        label = "violations"
    else:
        before = {r["id"]: set(r["_violations"]) for r in baseline}
        violations = {}
        for r in results:
            new = set(r["_violations"]) - before.get(r["id"], set())
            if new:
                violations[r["id"]] = len(new)
        count = sum(violations.values())
        label = "new violations"
    if count > limit:
        verdict = Verdict.FAIL
        reasons = [f"{count} {label} on labeled background activity (max {limit}): "
                   + ", ".join(f"{k} ({v})" for k, v in sorted(violations.items()))]
    elif labelled == 0:
        # Nothing to stay quiet on: the check was not performed, which proves nothing.
        verdict = Verdict.INCONCLUSIVE
        reasons = [("no labelled background event in the applicable scenarios: silence on activity the "
                    "rule must ignore cannot be shown")]
    else:
        verdict, reasons = Verdict.PASS, []
    return {"check": name, "verdict": verdict.value, "reasons": reasons, "count": count, "max": limit,
            "labelled_events": labelled, "by_scenario": violations}


def regression_check(base: list[dict[str, Any]], cand: list[dict[str, Any]],
                     scenarios: dict[str, LoadedScenario], settings: dict[str, Any]) -> dict[str, Any]:
    before = {r["id"]: r["detected"] for r in base}
    after = {r["id"]: r["detected"] for r in cand}
    lost = sorted(s for s in before if before[s] and not after.get(s, False))
    new = sorted(s for s in after if after[s] and not before.get(s, False))
    limit = int(settings["regression"]["max_lost"])
    if len(lost) > limit:
        verdict = Verdict.FAIL
        reasons = [f"{len(lost)} scenario(s) detected by the baseline are no longer detected: " + ", ".join(lost)]
    elif not any(applicable(r) for r in cand):
        verdict = Verdict.INCONCLUSIVE
        reasons = [("no labelled scenario with expected events applies to this rule: the absence of lost "
                    "detections shows nothing")]
    else:
        verdict, reasons = Verdict.PASS, []
    split_of = {k: v.scenario.split for k, v in scenarios.items()}
    return {"check": "regression", "verdict": verdict.value, "reasons": reasons, "max_lost": limit,
            "lost": [{"id": s, "split": split_of[s]} for s in lost],
            "new": [{"id": s, "split": split_of[s]} for s in new],
            "unchanged_detected": sorted(s for s in after if after[s] and before.get(s)),
            "unchanged_missed": sorted(s for s in after if not after[s] and not before.get(s))}


def fp_increase_check(base: dict[str, Any], cand: dict[str, Any], settings: dict[str, Any],
                      corpus: BenignCorpus) -> dict[str, Any]:
    new_keys = set(cand["_keys"]) - set(base["_keys"])
    removed = set(base["_keys"]) - set(cand["_keys"])
    limit = int(settings["fp"]["max_new_alerts"])
    new_alerts = [a for a in cand["_alerts"] if _row_key(a) in new_keys]
    hours = sum(v["hours"] for v in corpus.hosts.values())
    # An increase that alone exceeds the false-positive budget, on the exact lower bound of the
    # new-alert rate (widened by over-dispersion across hosts), is established: FAIL. A smaller
    # increase cannot be judged on data that is not validated benign: review it (INCONCLUSIVE).
    per_host_new = Counter(host_key(a) for a in new_alerts)
    phi = overdispersion({h: (v["events"], per_host_new.get(h, 0)) for h, v in corpus.hosts.items()})
    conf = float(settings["confidence"])
    budget = float(settings["fp"]["budget_per_10k"])
    bounds = rate_bounds(len(new_keys), corpus.n, phi, conf)
    if len(new_keys) <= limit:
        verdict, reasons = Verdict.PASS, []
    elif bounds.lower_per_10k is not None and bounds.lower_per_10k > budget:
        verdict = Verdict.FAIL
        reasons = [(f"{len(new_keys)} new alert(s) on {corpus.category} data: their rate alone, "
                    f"{bounds.lower_per_10k:.2f} per 10k on the {conf:.0%} lower bound, exceeds the "
                    f"false-positive budget of {budget:g}")]
    else:
        verdict = Verdict.INCONCLUSIVE
        reasons = [(f"{len(new_keys)} new alert(s) on {corpus.category} data (max {limit}); review them "
                    "before accepting")]
    return {"check": "fp_increase", "corpus": corpus.name, "verdict": verdict.value, "reasons": reasons,
            "new_alerts": len(new_keys), "removed_alerts": len(removed),
            "eligible_events": corpus.n, "new_per_10k": bounds.per_10k,
            "new_lower_per_10k": bounds.lower_per_10k, "new_upper_per_10k": bounds.upper_per_10k,
            "overdispersion_phi": round(phi, 4), "budget_per_10k": budget,
            "new_alerts_per_host_day": round(len(new_keys) / (hours / 24), 3) if hours > 0 else None,
            "new_alert_groups": _alert_groups(new_alerts, float(settings["fp"]["group_window_s"])),
            "top_new_sources": concentration(new_alerts)["by_process_access"] if new_alerts else [],
            "max": limit}


def validity_check(version: RuleVersion) -> dict[str, Any]:
    if version.absent:
        return {"check": "validity", "verdict": Verdict.ERROR.value, "reasons": [f"{version.source} not found"]}
    if version.error:
        return {"check": "validity", "verdict": Verdict.ERROR.value, "reasons": [version.error]}
    notes = []
    if version.fields and version.fields.case_mismatch:
        notes.append("field case differs from the schema: "
                     + ", ".join(f"{m['field']} (schema {m['schema']})" for m in version.fields.case_mismatch))
    return {"check": "validity", "verdict": Verdict.PASS.value, "reasons": notes}


def disabled_check(baseline: RuleVersion, candidate: RuleVersion) -> dict[str, Any]:
    """FAIL when the change takes an active rule out of service through its Sigma ``status``.

    A ``deprecated`` or ``unsupported`` rule still converts and still matches in RuleGate, so the
    regression checks would see no change, but deployment pipelines skip it: every detection it
    provided is lost. Retiring a rule is a decision to review by hand, like deleting it.
    """
    out: dict[str, Any] = {"check": "rule_status", "baseline_status": baseline.sigma_status,
                           "candidate_status": candidate.sigma_status}
    if candidate.disabled and not baseline.disabled:
        reason = (f"the change sets status {candidate.sigma_status!r}, which takes the rule out of service: "
                  "every detection it provided is lost (review and gate by hand)")
        return {**out, "verdict": Verdict.FAIL.value, "reasons": [reason]}
    return {**out, "verdict": Verdict.PASS.value, "reasons": []}


def baseline_check(version: RuleVersion) -> dict[str, Any]:
    """Gating check of the baseline version: present but unusable is an ERROR."""
    return {"check": "baseline_validity", "verdict": Verdict.ERROR.value, "source": version.source,
            "reasons": [(f"baseline {version.source} is invalid: {version.error}; fix or replace the reference "
                         "version, a comparison with an invalid reference cannot support any verdict")]}


# --- orchestration ----------------------------------------------------------------------

def all_scenarios(cfg: dict[str, Any]) -> list[Scenario]:
    scenarios = [s for m in cfg.get("manifests") or [] for s in load_manifest(m)]
    ids = Counter(s.id for s in scenarios)
    dup = [i for i, c in ids.items() if c > 1]
    if dup:
        raise DatasetError("scenario id(s) used in more than one manifest: " + ", ".join(sorted(dup)))
    check_scenario_splits(scenarios)
    return scenarios


@dataclass
class Inputs:
    scenarios: list[LoadedScenario]
    corpora: list[BenignCorpus]


def load_inputs(cfg: dict[str, Any], versions: list[RuleVersion], technique_filter: bool = True,
                dev_only: bool = False) -> Inputs:
    """Frozen inputs for a run. ``dev_only`` (rule tuning) never opens a held-out scenario
    or a benign test asset."""
    event_ids = {v.event_id for v in versions if v.usable and v.event_id is not None}
    scenarios = all_scenarios(cfg)
    if dev_only:
        scenarios = [s for s in scenarios if s.split == "dev"]
    if technique_filter:
        wanted = {t.split(".", 1)[1] for v in versions if v.usable for t in v.tags if t.startswith("attack.t")}
        if wanted:
            scenarios = [s for s in scenarios if s.technique.lower() in wanted]
    loaded = load_scenarios(scenarios, cfg.get("cache_dir", "data/cache"), event_ids) if event_ids else []
    corpora = load_benign_corpora(cfg, "dev" if dev_only else "test") if event_ids else []
    return Inputs(loaded, corpora)


def _measure(version: RuleVersion, inputs: Inputs, conns: dict[str, Any], bconns: dict[str, Any],
             settings: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"scenarios": [], "benign": []}
    if not version.usable:
        return out
    for ls in inputs.scenarios:
        out["scenarios"].append(measure_scenario(version, ls, conns[ls.scenario.id]))
    for corpus in inputs.corpora:
        m = measure_benign(version, corpus, bconns[corpus.name])
        m["groups"] = _alert_groups(m["_alerts"], float(settings["fp"]["group_window_s"]))
        m["concentration"] = concentration(m["_alerts"])
        out["benign"].append(m)
    return out


def _connections(inputs: Inputs) -> tuple[dict[str, Any], dict[str, Any]]:
    conns = {ls.scenario.id: load_events(ls.events)[0] for ls in inputs.scenarios}
    bconns = {c.name: load_events(c.events)[0] for c in inputs.corpora}
    return conns, bconns


def _close(*maps: dict[str, Any]) -> None:
    for m in maps:
        for conn in m.values():
            conn.close()


def absolute_checks(version: RuleVersion, measured: dict[str, Any], inputs: Inputs,
                    settings: dict[str, Any]) -> list[dict[str, Any]]:
    checks = [validity_check(version)]
    if not version.usable:
        return checks
    by_id = {ls.scenario.id: ls for ls in inputs.scenarios}
    checks.append(silence_check(measured["scenarios"], by_id))
    # Labelled background counts on every scenario, synthetic included: a violation is a
    # real defect of the rule against that fixture, and a clean result proves nothing more.
    checks.append(must_not_alert_check(measured["scenarios"], settings))
    checks.append(recall_check(measured["scenarios"], by_id, settings))
    corpus_by_name = {c.name: c for c in inputs.corpora}
    if not inputs.corpora:
        checks.append({"check": "false_positive_rate", "verdict": Verdict.INCONCLUSIVE.value,
                       "reasons": ["no benign corpus configured"]})
    for b in measured["benign"]:
        checks.append(fp_check(b["alerts"], b["per_host_alerts"], corpus_by_name[b["corpus"]], settings,
                               b["groups"]))
    return checks


def _public_measure(measured: dict[str, Any]) -> dict[str, Any]:
    return {
        "scenarios": [{k: v for k, v in r.items() if not k.startswith("_")}
                      | {"unexpected_sample": r["_unexpected_sample"], "violation_sample": r["_violation_sample"]}
                      for r in measured["scenarios"]],
        "benign": [{"corpus": b["corpus"], "alerts": b["alerts"], "per_host_alerts": b["per_host_alerts"],
                    "alert_groups": b["groups"], "concentration": b["concentration"]}
                   for b in measured["benign"]],
    }


def _now() -> str:
    """UTC time of the run, or SOURCE_DATE_EPOCH when set (reproducible reports)."""
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    moment = (dt.datetime.fromtimestamp(int(epoch), dt.UTC) if epoch.isdigit()
              else dt.datetime.now(dt.UTC))
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


ENGINE_DISTRIBUTIONS = ("pysigma", "pysigma-backend-sqlite", "pysigma-pipeline-sysmon", "evtx")


def engine_versions() -> dict[str, str]:
    """Versions of the packages that decide how rules and events are read."""
    from importlib import metadata
    found: dict[str, str] = {}
    for dist in ENGINE_DISTRIBUTIONS:
        try:
            found[dist] = metadata.version(dist)
        except metadata.PackageNotFoundError:
            found[dist] = "not installed"
    return found


def _finish(result: dict[str, Any], started: float) -> dict[str, Any]:
    """Add the run duration, except for reproducible runs (SOURCE_DATE_EPOCH set)."""
    if not os.environ.get("SOURCE_DATE_EPOCH", "").strip():
        result["duration_s"] = round(time.perf_counter() - started, 2)
    return result


def _config_hash(cfg: dict[str, Any]) -> str:
    return _sha(json.dumps(cfg, sort_keys=True, default=str))


def _envelope(cfg: dict[str, Any], settings: dict[str, Any], inputs: Inputs, mode: str) -> dict[str, Any]:
    synthetic = bool(inputs.scenarios) and all(ls.scenario.source_type == "synthetic" for ls in inputs.scenarios)
    return {
        "schema": REPORT_SCHEMA,
        "rulegate_version": __version__,
        "mode": mode,
        "generated_at": _now(),
        "config_sha256": _config_hash(cfg),
        "engine": engine_versions(),
        "settings": settings,
        "synthetic_only": synthetic,
        "scenarios": [scenario_info(ls) for ls in inputs.scenarios],
        "benign_corpora": [c.summary() for c in inputs.corpora],
    }


def _decide(checks: list[dict[str, Any]], gating: set[str], policy: str) -> tuple[Verdict, int]:
    verdict = worst(c["verdict"] for c in checks if c["check"] in gating)
    return verdict, exit_code(verdict, policy)


ABSOLUTE_GATING = {"validity", "silence", "must_not_alert", "recall", "false_positive_rate"}
COMPARE_GATING = {"validity", "baseline_validity", "rule_status", "regression", "must_not_alert_regression",
                  "fp_increase"}


def _tuning(settings: dict[str, Any], dev_only: bool) -> dict[str, Any]:
    if dev_only:
        settings = {**settings, "recall": {**settings["recall"], "split": "dev"}}
    return settings


def evaluate_rules(cfg: dict[str, Any], rule_paths: list[str | Path], *,
                   extra_fields: Iterable[str] = (), dev_only: bool = False) -> dict[str, Any]:
    """Absolute evaluation of each rule. Overall verdict: worst over rules.

    ``dev_only`` measures on tuning data only (dev scenarios, benign dev assets); its
    verdicts are labelled as tuning results and never stand for the frozen evaluation.
    """
    started = time.perf_counter()
    settings = _tuning(gate_settings(cfg), dev_only)
    extra = list(extra_fields) or list((cfg.get("fields") or {}).get("extra") or [])
    versions = [load_rule_version(Path(p).stem, Path(p).as_posix(), read_rule_file(p), extra) for p in rule_paths]
    if not versions:
        raise GateError("no rule to evaluate")
    inputs = load_inputs(cfg, versions, dev_only=dev_only)
    conns, bconns = _connections(inputs)
    try:
        rules = []
        for v in versions:
            measured = _measure(v, inputs, conns, bconns, settings)
            checks = absolute_checks(v, measured, inputs, settings)
            verdict, _code = _decide(checks, ABSOLUTE_GATING, settings["inconclusive_policy"])
            rules.append({"rule": v.describe(), "verdict": verdict.value, "checks": checks,
                          "measurements": _public_measure(measured)})
    finally:
        _close(conns, bconns)
    overall = worst(str(r["verdict"]) for r in rules)
    result = _envelope(cfg, settings, inputs, "evaluate-dev" if dev_only else "evaluate")
    result.update({"title": _title(versions), "rules": rules, "verdict": overall.value,
                   "exit_code": exit_code(overall, settings["inconclusive_policy"])})
    return _finish(result, started)


def compare_rules(cfg: dict[str, Any], baseline: RuleVersion, candidate: RuleVersion, *,
                  dev_only: bool = False) -> dict[str, Any]:
    """Differential gate between two versions of one rule on the same frozen inputs."""
    started = time.perf_counter()
    settings = _tuning(gate_settings(cfg), dev_only)
    inputs = load_inputs(cfg, [baseline, candidate], dev_only=dev_only)
    conns, bconns = _connections(inputs)
    try:
        mb = _measure(baseline, inputs, conns, bconns, settings)
        mc = _measure(candidate, inputs, conns, bconns, settings)
    finally:
        _close(conns, bconns)
    by_id = {ls.scenario.id: ls for ls in inputs.scenarios}
    checks = [validity_check(candidate)]
    notes = []
    gating = set(COMPARE_GATING)
    context = absolute_checks(candidate, mc, inputs, settings)[1:] if candidate.usable else []
    if baseline.status == "invalid":
        # Fail closed: an invalid reference is not "a rule that alerts on nothing".
        checks.append(baseline_check(baseline))
        notes.append("the baseline version exists but is invalid: no comparison was made")
    elif baseline.status == "absent" and settings["new_rule"] == "absolute":
        notes.append("new rule (gate.new_rule: absolute): no baseline version, so the candidate's absolute "
                     "checks gate the change")
        checks += context
        context = []
        gating |= ABSOLUTE_GATING
    elif candidate.usable:
        if baseline.usable:
            checks.append(disabled_check(baseline, candidate))
        if baseline.status == "absent":
            notes.append("new rule (gate.new_rule: differential): no baseline version, the regression checks "
                         "compare against an empty baseline; a new rule that alerts on nothing passes them")
        base_rows = mb["scenarios"] if baseline.usable else [
            {"id": r["id"], "detected": False, "_violations": []} for r in mc["scenarios"]]
        checks.append(regression_check(base_rows, mc["scenarios"], by_id, settings))
        checks.append(must_not_alert_check(mc["scenarios"], settings, baseline=base_rows))
        base_benign = {b["corpus"]: b for b in mb["benign"]} if baseline.usable else {}
        for b in mc["benign"]:
            corpus = next(c for c in inputs.corpora if c.name == b["corpus"])
            ref = base_benign.get(b["corpus"], {"_keys": [], "_alerts": []})
            checks.append(fp_increase_check(ref, b, settings, corpus))
        if not inputs.corpora:
            checks.append({"check": "fp_increase", "verdict": Verdict.INCONCLUSIVE.value,
                           "reasons": ["no benign corpus configured: new false positives cannot be measured"]})
    verdict, code = _decide(checks, gating, settings["inconclusive_policy"])
    result = _envelope(cfg, settings, inputs, "compare-dev" if dev_only else "compare")
    result.update({
        "title": _title([candidate]),
        "baseline": baseline.describe(), "candidate": candidate.describe(),
        "baseline_status": baseline.status,
        "notes": notes,
        "checks": checks,
        "context_checks": context,
        "measurements": {"baseline": _public_measure(mb), "candidate": _public_measure(mc)},
        "verdict": verdict.value,
        "exit_code": code,
    })
    return _finish(result, started)


def _title(versions: list[RuleVersion]) -> str:
    titles = [v.title for v in versions if v.title]
    if len(titles) == 1:
        return titles[0]
    return f"{len(versions)} rules" if versions else "no rule"
