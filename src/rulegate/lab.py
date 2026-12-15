"""Lab host records and the P0 gate (protocol section 3).

``lab/check-host.ps1`` writes one JSON record per lab host. ``rulegate lab-check``
compares the records before the pilot:

- at least 4 hosts, at least 2 per split (the split is chosen on each host);
- distinct host names, otherwise deduplication on (Computer, EventRecordID)
  would merge the events of two hosts;
- one Sysmon version and binary, one configuration file, and the same active
  rules on every host;
- no failed host check.

It prints keyed host tokens (the ones ``rulegate export`` writes), never the real
names, and can write the pilot manifest skeleton with the split fixed, to be
committed before the pilot.
"""

from __future__ import annotations

import datetime as dt
import glob
import json
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from .benign import SPLITS
from .export import Pseudonymizer

RECORD = "rulegate-host-check"
MIN_HOSTS = 4
MIN_PER_SPLIT = 2
SHA_PLACEHOLDER = "fill-in-after-export"
# Values that must be identical on every host, with how the report names them.
SAME_EVERYWHERE = (
    ("sysmon_version", "Sysmon version"),
    ("sysmon_binary_sha256", "Sysmon binary SHA-256"),
    ("config_sha256", "Sysmon configuration file SHA-256"),
    ("rules_sha256", "active Sysmon rules fingerprint"),
)


class LabError(Exception):
    pass


def expand_records(args: list[str]) -> list[Path]:
    """Record paths from files, folders (every *.host.json) and glob patterns, which
    Windows PowerShell does not expand for native commands."""
    paths: list[Path] = []
    for arg in args:
        p = Path(arg)
        if p.is_dir():
            paths += sorted(p.glob("*.host.json"))
        elif any(c in arg for c in "*?["):
            paths += [Path(m) for m in sorted(glob.glob(arg))]
        else:
            paths.append(p)
    if not paths:
        raise LabError("no host record found")
    return paths


def load_host_record(path: str | Path) -> dict[str, Any]:
    path = Path(path)
    try:
        data = json.loads(path.read_bytes().decode("utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LabError(f"{path.name}: not a readable JSON host record ({exc})") from exc
    if not isinstance(data, dict) or data.get("record") != RECORD:
        raise LabError(f"{path.name}: not a {RECORD} record (written by lab/check-host.ps1)")
    if data.get("version") != 1:
        raise LabError(f"{path.name}: unsupported record version {data.get('version')!r}")
    if not isinstance(data.get("computer"), str) or not data["computer"].strip():
        raise LabError(f"{path.name}: computer name missing")
    if data.get("split") not in SPLITS:
        raise LabError(f"{path.name}: split must be one of {SPLITS}")
    for key in ("sysmon", "config_file"):
        if not isinstance(data.get(key), dict):
            raise LabError(f"{path.name}: '{key}' section missing")
    if not isinstance(data.get("checks"), list):
        raise LabError(f"{path.name}: 'checks' list missing")
    return data


def _host(record: dict[str, Any], p: Pseudonymizer) -> dict[str, Any]:
    sysmon = record["sysmon"]
    products = record.get("security_products") or []
    if isinstance(products, dict):  # ConvertTo-Json may unwrap a one-item list
        products = [products]
    return {
        "token": p.host(record["computer"]),
        "split": record["split"],
        "os_build": (record.get("os") or {}).get("build"),
        "sysmon_version": sysmon.get("version"),
        "sysmon_binary_sha256": sysmon.get("binary_sha256"),
        "config_sha256": record["config_file"].get("sha256"),
        "rules_sha256": sysmon.get("rules_sha256"),
        "security_products": sorted({str(x.get("name")) for x in products if isinstance(x, dict) and x.get("name")}),
        "failed": [c.get("name") for c in record["checks"] if isinstance(c, dict) and c.get("status") == "fail"],
        "warned": [c.get("name") for c in record["checks"] if isinstance(c, dict) and c.get("status") == "warn"],
        "checked_utc": record.get("checked_utc"),
    }


def check_lab(records: list[dict[str, Any]], p: Pseudonymizer) -> dict[str, Any]:
    hosts = [_host(r, p) for r in records]
    problems: list[str] = []
    warnings: list[str] = []

    if len(hosts) < MIN_HOSTS:
        problems.append(f"{len(hosts)} host record(s): the protocol needs at least {MIN_HOSTS} hosts")
    for split in ("dev", "test"):
        n = sum(1 for h in hosts if h["split"] == split)
        if n < MIN_PER_SPLIT:
            problems.append(f"{n} {split} host(s): at least {MIN_PER_SPLIT} needed, assigned by host before the pilot")
    for token, n in sorted(Counter(h["token"] for h in hosts).items()):
        if n > 1:
            problems.append(f"{n} records share the host name {token}: deduplication on (Computer, EventRecordID) "
                            "would merge their events; give every host its own name")
    for field, label in SAME_EVERYWHERE:
        missing = [h["token"] for h in hosts if not h[field]]
        values = {h[field] for h in hosts if h[field]}
        if missing:
            problems.append(f"{label} unknown on {', '.join(missing)}")
        elif len(values) > 1:
            problems.append(f"{label} differs between hosts: "
                            + ", ".join(f"{h['token']}={str(h[field])[:16]}" for h in hosts))
    for h in hosts:
        if h["failed"]:
            problems.append(f"{h['token']}: failed host check(s): {', '.join(h['failed'])}")

    sids = Counter(r.get("machine_sid") for r in records if r.get("machine_sid"))
    if any(n > 1 for n in sids.values()):
        warnings.append("some hosts share a machine SID (clones without sysprep): harmless for workgroup hosts; "
                        "run sysprep /generalize before joining them to a domain")
    for h in hosts:
        if not h["security_products"]:
            warnings.append(f"{h['token']}: no security product recorded; declare EDR agents with -ExtraProducts")
        for name in h["warned"]:
            warnings.append(f"{h['token']}: host check '{name}' gave a warning (see its record)")

    def single(field: str) -> Any:
        values = {h[field] for h in hosts if h[field]}
        return values.pop() if len(values) == 1 else None

    provenance = {
        "sysmon_version": single("sysmon_version"),
        "sysmon_binary_sha256": single("sysmon_binary_sha256"),
        "sysmon_config_sha256": single("config_sha256"),
        "sysmon_rules_sha256": single("rules_sha256"),
        "os_builds": sorted({h["os_build"] for h in hosts if h["os_build"]}),
        "key_id": p.key_id(),
    }
    hosts.sort(key=lambda h: (SPLITS.index(h["split"]), h["token"]))
    return {"hosts": hosts, "problems": problems, "warnings": warnings, "provenance": provenance,
            "ok": not problems}


def render_lab(result: dict[str, Any]) -> str:
    out = ["Lab check (P0): host records compared before the pilot; names shown as keyed tokens", "",
           "| Host | Split | OS build | Sysmon | Active rules | Security products | Host checks |",
           "| --- | --- | --- | --- | --- | --- | --- |"]
    for h in result["hosts"]:
        rules = (h["rules_sha256"] or "unknown")[:12]
        checks = ("FAIL: " + ", ".join(h["failed"])) if h["failed"] else ("warn: " + ", ".join(h["warned"])
                                                                         if h["warned"] else "pass")
        out.append(f"| {h['token']} | {h['split']} | {h['os_build'] or '-'} | {h['sysmon_version'] or '-'} | "
                   f"{rules} | {', '.join(h['security_products']) or '-'} | {checks} |")
    prov = result["provenance"]
    out += ["", (f"Sysmon {prov['sysmon_version'] or '(differs or unknown)'}, configuration "
                f"{(prov['sysmon_config_sha256'] or '(differs or unknown)')}, key id {prov['key_id']}")]
    out += [f"PROBLEM {msg}" for msg in result["problems"]]
    out += [f"warning {msg}" for msg in result["warnings"]]
    verdict = ("PASS (the pilot can start)" if result["ok"]
               else "FAIL (fix the problems, then re-run the host checks)")
    out.append("P0 gate: " + verdict)
    return "\n".join(out)


def pilot_manifest(result: dict[str, Any], today: dt.date | None = None) -> str:
    """Pilot manifest skeleton for `rulegate size`, with the split fixed by host.

    Each sha256 is a placeholder that `size` refuses until it is replaced by the
    value `rulegate export` prints after the pilot.
    """
    if not result["ok"]:
        raise LabError("the P0 gate failed: no pilot manifest written")
    today = today or dt.datetime.now(dt.UTC).date()
    header = (f"# Pilot manifest written by `rulegate lab-check` on {today.isoformat()} (protocol 3 and 6.1).\n"
              "# The split is fixed here, before the pilot: commit this file before collecting.\n"
              "# After the 24 h pilot, export each host into data/pilot/ with the same key and replace\n"
              "# each sha256 with the value `rulegate export` prints. `rulegate size` refuses the file\n"
              "# until then. Host names are keyed tokens; no real name is stored here.\n")
    data = {
        "data_dir": "data/pilot",
        "provenance": result["provenance"],
        "hosts": [{"host": h["token"], "split": h["split"], "file": f"{h['token']}.jsonl",
                   "sha256": SHA_PLACEHOLDER, "hours": 24, "os_build": h["os_build"],
                   "security_products": h["security_products"]} for h in result["hosts"]],
    }
    text = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    # Quoted, so that a pasted digest stays a string (YAML reads an all-digit value as a number).
    text = text.replace(f"sha256: {SHA_PLACEHOLDER}\n", f'sha256: "{SHA_PLACEHOLDER}"\n')
    return header + text
