"""Synthetic benign corpora for tests. Generated in tmp_path, never committed, never measured."""

import copy
import datetime as dt
import hashlib
import json
from pathlib import Path

import yaml
from conftest import ROOT

CHANNEL = "Microsoft-Windows-Sysmon/Operational"
HOSTS = ("host-a", "host-b", "host-c")  # three hosts keep every share below 50%
WINDOW = {"start": "2026-11-01T00:00:00Z", "end": "2026-11-08T00:00:00Z"}  # 7 days
START = dt.datetime(2026, 11, 1)
SVCHOST = "C:\\Windows\\system32\\svchost.exe"
DEFENDER = "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe"
AGENT = "C:\\Program Files\\Backup\\agent.exe"


def lsass_event(record: int, host: str, source: str = SVCHOST, access: str = "0x1000", **extra) -> dict:
    t = START + dt.timedelta(seconds=record * 7 % (7 * 86_400))
    event = {
        "EventID": 10,
        "Channel": CHANNEL,
        "Computer": host,
        "EventRecordID": record,
        "UtcTime": t.strftime("%Y-%m-%d %H:%M:%S.000"),
        "SourceImage": source,
        "TargetImage": "C:\\Windows\\system32\\lsass.exe",
        "GrantedAccess": access,
        "CallTrace": "C:\\Windows\\SYSTEM32\\ntdll.dll+9c534|C:\\Windows\\System32\\KERNELBASE.dll+2726e",
        "SourceUser": "NT AUTHORITY\\SYSTEM",
    }
    event.update(extra)
    return event


def benign_events(n: int, matches: int = 0, match_access: str = "0x1010", match_sources=(AGENT,)) -> list[dict]:
    """n eligible events over three hosts. The first `matches` use `match_access`
    (cycling through `match_sources`); one event is the Defender positive control."""
    events = []
    for i in range(n):
        host = HOSTS[i % len(HOSTS)]
        if i < matches:
            events.append(lsass_event(i + 1, host, source=match_sources[i % len(match_sources)], access=match_access))
        elif i == matches:
            events.append(lsass_event(i + 1, host, source=DEFENDER))
        else:
            events.append(lsass_event(i + 1, host))
    return events


def write_corpus(tmp_path: Path, datasets: list[dict]) -> Path:
    """datasets: dicts with id, split, events and optional window/discarded/host.

    The default host is one per split: the protocol splits by host, and v0.3.1 refuses a
    host declared in both parts (the earlier default "mixed" sat in both)."""
    data_dir = tmp_path / "benign_data"
    data_dir.mkdir(exist_ok=True)
    entries = []
    for ds in datasets:
        f = data_dir / f"{ds['id']}.jsonl"
        f.write_text("".join(json.dumps(e) + "\n" for e in ds["events"]), encoding="utf-8")
        entry = {"id": ds["id"], "file": f.name, "sha256": hashlib.sha256(f.read_bytes()).hexdigest(),
                 "source_type": "benign_lab", "split": ds["split"], "host": ds.get("host", f"mixed-{ds['split']}"),
                 "discarded": ds.get("discarded", False)}
        window = ds.get("window", WINDOW)
        if window is not None:
            entry["window"] = dict(window)  # a shared dict would be written as a YAML alias, which is refused
        entries.append(entry)
    manifest = tmp_path / "benign_manifest.yaml"
    manifest.write_text(yaml.safe_dump({"data_dir": str(data_dir), "datasets": entries}), encoding="utf-8")
    return manifest


def config(manifest: Path | None, gating: Path, reference: Path, attack: bool = False) -> dict:
    """Load the real rulegate.yaml with absolute paths and the given rules and corpus."""
    cfg = copy.deepcopy(yaml.safe_load((ROOT / "rulegate.yaml").read_text(encoding="utf-8")))
    # The v0.2 lab-protocol tests use the original OTRF dev manifest only.
    cfg["manifests"] = [str(ROOT / "datasets" / "attack" / "manifest.yaml")] if attack else []
    cfg["cache_dir"] = str(ROOT / cfg["cache_dir"])
    cfg["rules"] = {"gating": str(gating), "reference": str(reference)}
    cfg["benign"]["manifests"] = [str(manifest)] if manifest else []
    return cfg


def write_rule(directory: Path, name: str, selection: str, extra_detection: str = "",
               condition: str = "selection") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(
        f"title: {name}\n"
        "tags:\n  - attack.t1003.001\n"
        "logsource:\n  category: process_access\n  product: windows\n"
        "detection:\n  selection:\n" + selection + extra_detection + f"  condition: {condition}\n",
        encoding="utf-8",
    )
    return path
