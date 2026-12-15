"""tools/siem_parity.py: which events the engine and a SIEM flag, on fictitious hosts."""

import importlib.util
import json
import sys

import pytest
from conftest import ROOT

_spec = importlib.util.spec_from_file_location("siem_parity", ROOT / "tools" / "siem_parity.py")
sp = importlib.util.module_from_spec(_spec)
sys.modules["siem_parity"] = sp
_spec.loader.exec_module(sp)

RULE = ROOT / "rules" / "rulegate" / "lsass_suspicious_access.yml"
LSASS = "C:\\Windows\\system32\\lsass.exe"


def _event(record, source, access="0x1fffff", host="WS-FICTIF-01"):
    return {"EventID": 10, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": host,
            "EventRecordID": record, "SourceImage": source, "TargetImage": LSASS, "GrantedAccess": access,
            "CallTrace": "C:\\Windows\\SYSTEM32\\ntdll.dll+9d4c4"}


EVENTS = [
    _event(1, "C:\\Users\\alice.fictive\\tool.exe"),              # flagged
    _event(2, "C:\\Windows\\system32\\wbem\\wmiprvse.exe"),        # excluded component, logged in lower case
    _event(3, "C:\\Windows\\System32\\svchost.exe", "0x1000"),     # mask not in the rule
    _event(4, "C:\\Temp\\dump.exe", host="ws-fictif-02"),          # flagged
]


def _prepared(tmp_path, events=EVENTS):
    data = tmp_path / "events.jsonl"
    data.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
    return sp.prepare(RULE, [data])


def test_prepare_keys_every_event_and_lists_what_the_engine_flags(tmp_path):
    expected = _prepared(tmp_path)
    assert expected["events"] == ["ws-fictif-01|1", "ws-fictif-01|2", "ws-fictif-01|3", "ws-fictif-02|4"]
    assert expected["flagged"] == ["ws-fictif-01|1", "ws-fictif-02|4"]
    assert len(expected["rule_sha256"]) == 64 and expected["inputs"][0]["sha256"]


@pytest.mark.parametrize("events, message", [
    ([_event(1, "a.exe"), _event(1, "b.exe", host="WS-FICTIF-01")], "appears twice"),
    ([{**_event(1, "a.exe"), "EventRecordID": "x"}], "not an integer"),
    ([{**_event(1, "a.exe"), "Computer": ""}], "no computer name"),
    ([], "no events"),
])
def test_prepare_refuses_events_that_cannot_be_joined(tmp_path, events, message):
    with pytest.raises(sp.ParityError, match=message):
        _prepared(tmp_path, events)


ALL = {"ws-fictif-01|1", "ws-fictif-01|2", "ws-fictif-01|3", "ws-fictif-02|4"}


@pytest.mark.parametrize("alerts, ingested, verdict, reason", [
    ({"ws-fictif-01|1", "ws-fictif-02|4"}, ALL, "PASS", "same 2 of 4"),
    ({"ws-fictif-01|1", "ws-fictif-01|2", "ws-fictif-02|4"}, ALL, "FAIL", "flags 1 event(s) that the engine"),
    ({"ws-fictif-01|1"}, ALL, "FAIL", "misses 1 event(s)"),
    ({"ws-fictif-01|1"}, ALL - {"ws-fictif-02|4"}, "INCONCLUSIVE", "1 replayed event(s) are not in the SIEM"),
    ({"ws-fictif-01|1", "ws-fictif-02|4"}, None, "INCONCLUSIVE", "events lost at ingestion would hide"),
    ({"ws-fictif-01|1"}, None, "INCONCLUSIVE", "cannot be told from events lost"),
])
def test_compare_verdicts(tmp_path, alerts, ingested, verdict, reason):
    result = sp.compare(_prepared(tmp_path), alerts, ingested)
    assert result["verdict"] == verdict and result["exit_code"] == sp.EXIT[verdict]
    assert any(reason in r for r in result["reasons"]), result["reasons"]


def test_compare_is_inconclusive_when_the_replay_cannot_show_a_difference(tmp_path):
    expected = _prepared(tmp_path, [_event(3, "C:\\Windows\\System32\\svchost.exe", "0x1000")])
    result = sp.compare(expected, set(), {"ws-fictif-01|3"})
    assert result["verdict"] == "INCONCLUSIVE" and "flags 0 of 1" in result["reasons"][0]


def test_compare_refuses_exports_outside_the_replay(tmp_path):
    with pytest.raises(sp.ParityError, match="not in the replay"):
        sp.compare(_prepared(tmp_path), {"other-host|9"}, ALL)
    with pytest.raises(sp.ParityError, match="format"):
        sp.compare({"format": 99}, set(), None)


def test_read_export_reads_csv_json_lines_and_nested_fields(tmp_path):
    csv_file = tmp_path / "alerts.csv"
    csv_file.write_text("host,record\nWS-FICTIF-01,1\nws-fictif-02,4\n", encoding="utf-8")
    assert sp.read_export(csv_file, "host", "record") == {"ws-fictif-01|1", "ws-fictif-02|4"}
    nested = tmp_path / "alerts.jsonl"
    nested.write_text('{"winlog": {"computer_name": "WS-FICTIF-01", "record_id": "1"}}\n', encoding="utf-8")
    assert sp.read_export(nested, "winlog.computer_name", "winlog.record_id") == {"ws-fictif-01|1"}
    flat = tmp_path / "alerts.json"
    flat.write_text('[{"winlog.computer_name": "ws-fictif-02", "winlog.record_id": 4}]', encoding="utf-8")
    assert sp.read_export(flat, "winlog.computer_name", "winlog.record_id") == {"ws-fictif-02|4"}
    bad = tmp_path / "bad.jsonl"
    for text in ("[1]\n", '{"a": 1}\n2\n', "{not json\n"):
        bad.write_text(text, encoding="utf-8")
        with pytest.raises(sp.ParityError):
            sp.read_export(bad, "a", "b")
    with pytest.raises(sp.ParityError, match="no computer name"):
        sp.read_export(nested, "Computer", "winlog.record_id")


def test_a_case_sensitive_siem_is_caught(tmp_path):
    """A SIEM that compares the exclusion list case-sensitively (simulated here by the Sigma
    `cased` modifier) alerts on the excluded component logged as `system32`: parity FAIL."""
    cased = tmp_path / "cased.yml"
    cased.write_text(RULE.read_text(encoding="utf-8").replace("        SourceImage:\n", "        SourceImage|cased:\n"),
                     encoding="utf-8")
    data = tmp_path / "events.jsonl"
    data.write_text("".join(json.dumps(e) + "\n" for e in EVENTS), encoding="utf-8")
    siem = sp.prepare(cased, [data])["flagged"]
    result = sp.compare(sp.prepare(RULE, [data]), set(siem), ALL)
    assert result["verdict"] == "FAIL" and result["siem_only"]["keys"] == ["ws-fictif-01|2"]


def test_main_end_to_end(tmp_path, capsys):
    data = tmp_path / "events.jsonl"
    data.write_text("".join(json.dumps(e) + "\n" for e in EVENTS), encoding="utf-8")
    assert sp.main(["prepare", str(RULE), str(data), "--out", str(tmp_path / "p")]) == 0
    alerts = tmp_path / "alerts.csv"
    alerts.write_text("Computer,EventRecordID\nWS-FICTIF-01,1\nWS-FICTIF-02,4\n", encoding="utf-8")
    ingested = tmp_path / "ingested.csv"
    ingested.write_text("Computer,EventRecordID\n" + "".join(f"{k.split('|')[0]},{k.split('|')[1]}\n" for k in ALL),
                        encoding="utf-8")
    assert sp.main(["compare", str(tmp_path / "p"), "--alerts", str(alerts), "--ingested", str(ingested),
                    "--out", str(tmp_path / "r")]) == 0
    assert json.loads((tmp_path / "r" / "parity.json").read_text())["verdict"] == "PASS"
    assert "# SIEM parity: PASS" in (tmp_path / "r" / "parity.md").read_text()
    assert sp.main(["compare", str(tmp_path / "p"), "--alerts", str(alerts)]) == 3
    assert sp.main(["compare", str(tmp_path / "missing"), "--alerts", str(alerts)]) == 2
    assert "ERROR" in capsys.readouterr().err
