"""tools/event_inventory.py: Sysmon events per Event ID, on fictitious events."""

import importlib.util
import json
import sys

import yaml
from conftest import ROOT

_spec = importlib.util.spec_from_file_location("event_inventory", ROOT / "tools" / "event_inventory.py")
ei = importlib.util.module_from_spec(_spec)
sys.modules["event_inventory"] = ei
_spec.loader.exec_module(ei)

SYSMON = "Microsoft-Windows-Sysmon/Operational"
EVENTS = [
    {"Channel": SYSMON, "EventID": 1, "Image": "C:\\Tools\\procdump64.exe", "CommandLine": "procdump64 -ma lsass.exe"},
    {"Channel": SYSMON, "EventID": "1", "Image": "C:\\Windows\\notepad.exe", "CommandLine": "notepad"},
    {"Channel": SYSMON, "EventID": 10, "SourceImage": "x.exe"},
    {"Channel": "Security", "EventID": 1},
    {"Channel": SYSMON, "EventID": "n/a"},
]


def _file(tmp_path, name="dev-sample.jsonl"):
    path = tmp_path / name
    path.write_text("".join(json.dumps(e) + "\n" for e in EVENTS), encoding="utf-8")
    return path


def test_counts_sysmon_events_and_matching_process_creations(tmp_path, capsys):
    out = tmp_path / "inv.json"
    assert ei.main([str(_file(tmp_path)), "--pattern", "PROCDUMP", "--json", str(out)]) == 0
    summary = json.loads(out.read_text())
    assert summary["eid"] == {"1": 2, "10": 1}
    assert summary["eid1_matching"] == 1 and summary["files_with_eid1_matching"] == 1
    assert "procdump64 -ma" not in capsys.readouterr().out  # counts only without --show


def test_show_prints_lines_on_dev_files_and_refuses_held_out_ones(tmp_path, capsys):
    path = _file(tmp_path)
    manifest = tmp_path / "m.yaml"
    manifest.write_text(yaml.safe_dump({"base_url": "https://example.org/", "split": "heldout", "scenarios": [
        {"id": "s", "file": path.name, "sha256": "a" * 64, "source_type": "public_attack",
         "technique": "T1003.001", "expected": [{"EventID": 10}]}]}), encoding="utf-8")
    assert ei.main([str(path), "--pattern", "procdump", "--show", "--manifest", str(manifest)]) == 2
    assert "held-out" in capsys.readouterr().err
    dev = tmp_path / "dev.yaml"
    dev.write_text(manifest.read_text().replace("split: heldout", "split: dev"), encoding="utf-8")
    assert ei.main([str(path), "--pattern", "procdump", "--show", "--manifest", str(dev)]) == 0
    assert "procdump64 -ma lsass.exe" in capsys.readouterr().out


def test_unreadable_file_is_an_error(tmp_path, capsys):
    bad = tmp_path / "bad.jsonl"
    bad.write_text("{not json\n", encoding="utf-8")
    assert ei.main([str(bad)]) == 2
    assert "ERROR" in capsys.readouterr().err
