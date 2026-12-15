"""Engine tests. Each known pitfall has its own test; fixtures are synthetic."""

import shutil
import sqlite3

import pytest
from conftest import FIXTURES, OWN_RULE, ROOT

from rulegate.datasets import iter_events, load_manifest
from rulegate.engine import convert_rule, load_events, run_rule
from rulegate.evaluate import evaluate, load_config


def sources(alerts):
    return {a.get("SourceImage", "").split("\\")[-1] for a in alerts}


@pytest.fixture
def eid10():
    conn, _n = load_events(iter_events(FIXTURES / "sysmon_eid10.jsonl"))
    yield conn
    conn.close()


def rule_yaml(selection: str) -> str:
    return (
        "title: test rule\n"
        "logsource:\n  category: process_access\n  product: windows\n"
        "detection:\n  selection:\n" + selection + "  condition: selection\n"
    )


# Pitfall 1: integer types -------------------------------------------------------

def test_untyped_text_eventid_silently_matches_nothing():
    """Shows the failure mode the engine avoids: '10' in an untyped column != 10."""
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE logs (EventID)")
    conn.execute("INSERT INTO logs VALUES ('10')")
    assert conn.execute("SELECT * FROM logs WHERE EventID=10").fetchall() == []
    conn.close()


def test_eventid_is_stored_as_integer(eid10):
    types = {r[1]: r[2] for r in eid10.execute("PRAGMA table_info(logs)")}
    assert types["EventID"] == "INTEGER"
    stored = {r[0] for r in eid10.execute("SELECT DISTINCT typeof(EventID) FROM logs")}
    assert stored == {"integer"}  # including the event whose EventID was the string "10"
    assert "text_eventid.exe" in sources(run_rule(eid10, OWN_RULE))


# Pitfall 2: field cited by the rule but absent from the data ---------------------

def test_missing_field_becomes_null_column(eid10):
    rule = rule_yaml("    TargetImage|endswith: '\\lsass.exe'\n    SourceUser|contains: 'AUTHORI'\n")
    assert run_rule(eid10, rule) == []
    cols = {r[1] for r in eid10.execute("PRAGMA table_info(logs)")}
    assert "SourceUser" in cols


def test_sigmahq_rule_with_sourceuser_filter_runs(eid10):
    rule = ROOT / "rules" / "sigmahq" / "proc_access_win_lsass_memdump.yml"
    run_rule(eid10, rule)  # must not raise "no such column: SourceUser"


# Pitfall 3: field names differing only by case ----------------------------------

def test_case_only_field_names_are_merged():
    conn, n = load_events(iter_events(FIXTURES / "case_collision.jsonl"))
    cols = [r[1] for r in conn.execute("PRAGMA table_info(logs)")]
    assert len(cols) == len({c.lower() for c in cols})
    assert n == 3
    rule = rule_yaml("    ProcessID: 4242\n")
    assert len(run_rule(conn, rule)) == 2  # one event used ProcessId, the other ProcessID
    conn.close()


# Pitfall 4: Channel ---------------------------------------------------------------

def test_channel_condition_is_added():
    sql = " ".join(convert_rule(OWN_RULE))
    assert "Channel='Microsoft-Windows-Sysmon/Operational'" in sql
    assert "EventID=10" in sql


def test_eventid_10_from_other_channel_does_not_match(eid10):
    assert "other_channel.exe" not in sources(run_rule(eid10, OWN_RULE))


# Pitfall 5: case-insensitive comparison -----------------------------------------

def test_sqlite_equality_is_case_sensitive_by_default():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE logs (GrantedAccess TEXT)")
    conn.execute("INSERT INTO logs VALUES ('0x1FFFFF')")
    assert conn.execute("SELECT * FROM logs WHERE GrantedAccess='0x1fffff'").fetchall() == []
    conn.close()


def test_uppercase_granted_access_matches_lowercase_rule(eid10):
    rule = rule_yaml("    TargetImage|endswith: '\\lsass.exe'\n    GrantedAccess: '0x1fffff'\n")
    assert "upper_case.exe" in sources(run_rule(eid10, rule))


# Pitfall 6: positive control ----------------------------------------------------

def test_positive_control_fixture(eid10):
    hits = sources(run_rule(eid10, OWN_RULE))
    assert {"positive.exe", "upper_case.exe", "text_eventid.exe"} <= hits
    assert "svchost.exe" not in hits


def _real_data_available() -> bool:
    cfg = load_config(ROOT / "rulegate.yaml")
    cache = ROOT / cfg["cache_dir"]
    return all((cache / s.file).exists() for s in load_manifest(ROOT / cfg["manifests"][0]))


real_data = pytest.mark.skipif(not _real_data_available(), reason="run `python -m rulegate fetch` first")


def _config_at_root(tmp_path, gating_dir, reference_dir):
    cfg = load_config(ROOT / "rulegate.yaml")
    cfg["manifests"] = [str(ROOT / "datasets" / "attack" / "manifest.yaml")]  # v0.2 dev scenarios
    cfg["cache_dir"] = str(ROOT / cfg["cache_dir"])
    cfg["rules"] = {"gating": str(gating_dir), "reference": str(reference_dir)}
    return cfg


@real_data
def test_positive_control_real_data(tmp_path):
    """Fails if the gating rule detects no public attack scenario at all."""
    cfg = _config_at_root(tmp_path, ROOT / "rules" / "rulegate", tmp_path / "none")
    ev = evaluate(cfg)
    own = next(r for r in ev["rules"] if r["file"].endswith("lsass_suspicious_access.yml"))
    assert own["error"] is None
    assert own["by_source"]["public_attack"]["detected"] >= 1


@real_data
def test_failing_gating_rule_exits_1_and_reference_never_blocks(tmp_path):
    weak = tmp_path / "gating"
    weak.mkdir()
    shutil.copy(ROOT / "rules" / "sigmahq" / "proc_access_win_lsass_susp_access_flag.yml", weak)
    assert evaluate(_config_at_root(tmp_path, weak, ROOT / "rules" / "sigmahq"))["exit_code"] == 1
    # The same weak rule as reference only: the gate depends on the gating rule alone.
    # The own rule detects 4/4, but four scenarios cannot prove recall >= 0.85 and no
    # benign corpus is configured: INCONCLUSIVE (exit 3), never a PASS.
    ev = evaluate(_config_at_root(tmp_path, ROOT / "rules" / "rulegate", ROOT / "rules" / "sigmahq"))
    assert ev["exit_code"] == 3


# Pitfall 7: a rule that converts to several overlapping queries --------------------------
# A Sigma `condition` list yields one SQL query per item. v0.3.0 concatenated their results,
# so an event matched by two items counted twice in every metric built on run_rule.

def _multi(conditions: str) -> str:
    return ("title: multi-condition rule\n"
            "logsource:\n  category: process_access\n  product: windows\n"
            "detection:\n"
            "  lsass:\n    TargetImage|endswith: '\\lsass.exe'\n"
            "  full:\n    GrantedAccess: '0x1fffff'\n"
            "  condition:\n" + conditions)


def _event(i, access="0x1fffff", source="C:\\Tools\\x.exe"):
    return {"EventID": 10, "Channel": "Microsoft-Windows-Sysmon/Operational", "EventRecordID": i,
            "Computer": "WS01", "SourceImage": source, "TargetImage": "C:\\Windows\\System32\\lsass.exe",
            "GrantedAccess": access}


def test_identical_condition_items_count_each_event_once():
    events = [_event(1), _event(2, "0x1010"), _event(3, "0x1410")]
    conn, _ = load_events(events)
    once = run_rule(conn, "r", convert_rule(_multi("    - lsass\n")))
    queries = convert_rule(_multi("    - lsass\n    - lsass\n"))
    assert len(queries) == 2  # the backend really produces two queries
    twice = run_rule(conn, "r", queries)
    assert len(once) == len(twice) == 3
    assert [r["EventRecordID"] for r in twice] == [1, 2, 3]


def test_partially_overlapping_condition_items_give_the_union():
    events = [_event(1), _event(2, "0x1010"), _event(3)]
    conn, _ = load_events(events)
    alerts = run_rule(conn, "r", convert_rule(_multi("    - lsass and full\n    - lsass\n")))
    assert sorted(r["EventRecordID"] for r in alerts) == [1, 2, 3]  # v0.3.0: 5 rows (1 and 3 twice)


def test_distinct_events_with_identical_fields_are_not_merged():
    """Two records identical field for field (no EventRecordID) are two observations."""
    twin = {k: v for k, v in _event(0).items() if k != "EventRecordID"}
    conn, n = load_events([dict(twin), dict(twin)])
    assert n == 2
    assert len(run_rule(conn, "r", convert_rule(_multi("    - lsass\n    - lsass and full\n")))) == 2


def test_event_identity_field_is_reserved():
    from rulegate.engine import EVENT_KEY
    with pytest.raises(ValueError, match="reserved"):
        load_events([{**_event(1), EVENT_KEY.upper(): 3}])


def test_rows_without_identity_are_refused():
    conn, _ = load_events([_event(1)])
    with pytest.raises(RuntimeError, match="identity"):
        run_rule(conn, "r", ["SELECT SourceImage FROM logs"])


def test_empty_input_still_runs_queries():
    conn, n = load_events([])
    assert n == 0 and run_rule(conn, "r", convert_rule(_multi("    - lsass\n"))) == []
