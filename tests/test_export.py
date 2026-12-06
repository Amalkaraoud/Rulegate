"""Exporter (wevtutil XML -> JSON lines) and pseudonymisation, on fixtures."""

import pytest

from rulegate.__main__ import main
from rulegate.benign import Denominator, classify
from rulegate.datasets import iter_events
from rulegate.engine import load_events, run_rule
from rulegate.export import ExportError, Pseudonymizer, export, iter_xml_events

from conftest import FIXTURES, ROOT

XML = FIXTURES / "sysmon_events.xml"
KEY = b"test-key-not-a-secret"
PRIVATE = ("alice", "martin", "corp", "ws01", "1111111111", "3333333333-1001")


def exported(tmp_path, pseudonymizer=None, source=XML):
    out = tmp_path / "out.jsonl"
    export(source, out, pseudonymizer)
    return out, list(iter_events(out))


# --- exporter --------------------------------------------------------------------

def test_export_produces_otrf_style_events(tmp_path):
    _, events = exported(tmp_path)
    assert len(events) == 4
    first = events[0]
    assert first["EventID"] == 10 and isinstance(first["EventID"], int)
    assert first["EventRecordID"] == 41001 and isinstance(first["EventRecordID"], int)
    assert first["Channel"] == "Microsoft-Windows-Sysmon/Operational"
    assert first["Computer"] == "WS01.corp.example"
    assert first["TargetImage"] == "C:\\Windows\\system32\\lsass.exe"
    assert first["GrantedAccess"] == "0x1000"
    assert first["UtcTime"] == "2026-11-02 08:15:30.123"
    assert events[3]["SourceUser"] == "AUTORITE NT\\Système"


def test_exported_events_feed_the_common_denominator(tmp_path):
    _, events = exported(tmp_path)
    reasons = [classify(e, Denominator()) for e in events]
    assert reasons == [None, None, "other_event_id", None]


@pytest.mark.parametrize("wrap", ["root", "declaration_and_bom"])
def test_export_accepts_root_declaration_and_bom(tmp_path, wrap):
    body = XML.read_text(encoding="utf-8")
    if wrap == "root":
        text = "<Events>\n" + body + "</Events>\n"
    else:
        text = "\ufeff<?xml version='1.0' encoding='utf-8'?>\n" + body
    src = tmp_path / "in.xml"
    src.write_text(text, encoding="utf-8")
    assert [e["EventRecordID"] for e in iter_xml_events(src)] == [41001, 41002, 41003, 41004]


def test_export_refuses_dtd_and_leaves_no_partial_output(tmp_path):
    src = tmp_path / "evil.xml"
    src.write_text('<!DOCTYPE x [<!ENTITY a "aaaa">]>\n' + XML.read_text(encoding="utf-8"), encoding="utf-8")
    out = tmp_path / "out.jsonl"
    with pytest.raises(ExportError, match="DTD or entity"):
        export(src, out, None)
    assert not out.exists() and not (tmp_path / "out.jsonl.part").exists()


def test_export_reports_malformed_xml(tmp_path):
    src = tmp_path / "broken.xml"
    src.write_text("<Event><System><EventID>10</EventID></System>", encoding="utf-8")
    with pytest.raises(ExportError, match="malformed event XML"):
        export(src, tmp_path / "out.jsonl", None)


# --- pseudonymisation ------------------------------------------------------------

def test_pseudonymised_output_contains_no_private_value(tmp_path):
    out, events = exported(tmp_path, Pseudonymizer(KEY))
    text = out.read_text(encoding="utf-8").lower()
    for value in PRIVATE:
        assert value not in text, value
    assert events[1]["SourceUser"].startswith("dom-") and "\\user-" in events[1]["SourceUser"]
    assert events[2]["UserID"].startswith("sid-")


def test_system_accounts_and_sids_are_kept(tmp_path):
    _, events = exported(tmp_path, Pseudonymizer(KEY))
    assert events[0]["SourceUser"] == "NT AUTHORITY\\SYSTEM"
    assert events[1]["TargetUser"] == "NT AUTHORITY\\SYSTEM"
    assert events[3]["SourceUser"] == "AUTORITE NT\\Système"
    assert events[0]["UserID"] == "S-1-5-18"
    p = Pseudonymizer(KEY)
    for kept in ("NT SERVICE\\TrustedInstaller", "BUILTIN\\Administrators", "Window Manager\\DWM-1",
                 "Font Driver Host\\UMFD-0", "NT-AUTORITÄT\\SYSTEM", "SYSTEM", "LOCAL SERVICE"):
        assert p.account(kept) == kept


def test_tokens_are_stable_and_keyed(tmp_path):
    a, b, other = Pseudonymizer(KEY), Pseudonymizer(KEY), Pseudonymizer(b"another-key")
    assert a.account("CORP\\alice.martin") == b.account("corp\\ALICE.MARTIN")
    assert a.account("CORP\\alice.martin") != other.account("CORP\\alice.martin")
    assert a.host("WS01.corp.example") == a.host("WS01") == a.host("ws01")
    with pytest.raises(ExportError, match="empty"):
        Pseudonymizer(b"")


def test_paths_and_host_names_in_free_text(tmp_path):
    _, events = exported(tmp_path, Pseudonymizer(KEY))
    host_token = events[2]["Computer"]
    assert host_token.startswith("host-")
    assert f"\\\\{host_token}\\backup" in events[2]["CommandLine"]
    assert events[2]["CurrentDirectory"] == "C:\\Users\\Public\\"                # kept profile
    assert events[2]["ParentImage"] == "C:\\Windows\\System32\\pcasvc.exe"       # no partial host match
    assert events[1]["SourceImage"].startswith("C:\\Users\\user-")
    assert events[1]["SourceImage"].endswith("\\AppData\\Local\\Programs\\Backup\\agent.exe")


def test_name_seen_before_its_account_is_still_replaced(tmp_path):
    """Two-pass export: the CommandLine of the first event names a user whose
    account only appears in a later event."""
    events = XML.read_text(encoding="utf-8").splitlines()
    src = tmp_path / "reordered.xml"
    src.write_text("\n".join([events[2], events[0], events[1], events[3]]) + "\n", encoding="utf-8")
    p = Pseudonymizer(KEY)
    out = tmp_path / "out.jsonl"
    export(src, out, p)
    assert "alice" not in out.read_text(encoding="utf-8").lower()
    first = next(iter_events(out))
    assert "user-" in first["CommandLine"]


def test_leak_check_blocks_output(tmp_path, monkeypatch):
    p = Pseudonymizer(KEY)
    monkeypatch.setattr(p, "text", lambda value: value)  # simulate a missed replacement
    out = tmp_path / "out.jsonl"
    with pytest.raises(ExportError, match=r"still contains \d+ private identifier"):
        export(XML, out, p)
    assert not out.exists() and not (tmp_path / "out.jsonl.part").exists()


def test_dedup_and_lsass_fields_survive_pseudonymisation(tmp_path):
    _, plain = exported(tmp_path)
    _, pseudo = exported(tmp_path, Pseudonymizer(KEY))
    d = Denominator()
    assert [classify(e, d) for e in plain] == [classify(e, d) for e in pseudo]
    for p, q in zip(plain, pseudo):
        assert (p["EventRecordID"], p.get("GrantedAccess"), p.get("TargetImage")) == \
               (q["EventRecordID"], q.get("GrantedAccess"), q.get("TargetImage"))


def test_sigmahq_sourceuser_filter_still_works_after_pseudonymisation():
    """SigmaHQ memdump rule filters SourceUser containing AUTHORI/AUTORI. If system
    accounts were pseudonymised, the filter would stop working and add false FP."""
    rule = ROOT / "rules" / "sigmahq" / "proc_access_win_lsass_memdump.yml"
    base = {"EventID": 10, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "WS01",
            "SourceImage": "C:\\Tools\\dumper.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe",
            "GrantedAccess": "0x1fffff", "CallTrace": "C:\\Windows\\SYSTEM32\\dbghelp.dll+1234"}
    events = [dict(base, EventRecordID=1, SourceUser="NT AUTHORITY\\SYSTEM"),
              dict(base, EventRecordID=2, SourceUser="AUTORITE NT\\Système"),
              dict(base, EventRecordID=3, SourceUser="CORP\\alice.martin")]
    p = Pseudonymizer(KEY)
    for batch in (events, [p.event(e) for e in events]):
        conn, _ = load_events(batch)
        alerts = run_rule(conn, rule)
        assert [a["EventRecordID"] for a in alerts] == [3]


# --- CLI ---------------------------------------------------------------------------

def test_export_cli_requires_a_key(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("RULEGATE_PSEUDO_KEY", raising=False)
    out = tmp_path / "out.jsonl"
    assert main(["export", str(XML), str(out)]) == 2
    assert "needs a key" in capsys.readouterr().err
    assert not out.exists()


def test_export_cli_with_key_file(tmp_path, capsys):
    key = tmp_path / "pseudo.key"
    key.write_bytes(KEY + b"\n")
    out = tmp_path / "out.jsonl"
    assert main(["export", str(XML), str(out), "--key-file", str(key)]) == 0
    assert "exported 4 events" in capsys.readouterr().out
    assert "alice" not in out.read_text(encoding="utf-8").lower()
    # Same key through the environment gives byte-identical output.
    out2 = tmp_path / "out2.jsonl"
    import os
    os.environ["RULEGATE_PSEUDO_KEY"] = KEY.decode()
    try:
        assert main(["export", str(XML), str(out2)]) == 0
    finally:
        del os.environ["RULEGATE_PSEUDO_KEY"]
    assert out.read_bytes() == out2.read_bytes()
