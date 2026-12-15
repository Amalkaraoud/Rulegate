"""Property: adding a condition item that is logically implied by the rule changes nothing.

For a Sigma rule with condition C, the rule with condition list [C, C] or [C, C and X]
selects the same events (union of the same set and a subset of it). Every count, metric
and verdict built on ``run_rule`` must therefore be identical: the engine counts events,
not query rows.
"""

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from rulegate.engine import convert_rule, load_events, run_rule
from rulegate.metrics import concentration, score_scenario

MASKS = ["0x1010", "0x1410", "0x1fffff", "0x1000", "0x40"]
SOURCES = ["C:\\Tools\\a.exe", "C:\\Windows\\System32\\svchost.exe", "C:\\Temp\\b.exe"]

events_strategy = st.lists(
    st.tuples(st.sampled_from(MASKS), st.sampled_from(SOURCES), st.booleans(), st.booleans()),
    min_size=0, max_size=40)


def _rows(spec):
    out = []
    for i, (mask, source, lsass, with_id) in enumerate(spec):
        ev = {"EventID": 10, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": f"WS{i % 3}",
              "SourceImage": source, "GrantedAccess": mask,
              "TargetImage": "C:\\Windows\\System32\\lsass.exe" if lsass else "C:\\Windows\\explorer.exe"}
        if with_id:  # some events have no record id, so identical twins can occur
            ev["EventRecordID"] = i
        out.append(ev)
    return out


def _rule(condition_items):
    return ("title: property rule\nlogsource:\n  category: process_access\n  product: windows\n"
            "detection:\n"
            "  lsass:\n    TargetImage|endswith: '\\lsass.exe'\n"
            "  masks:\n    GrantedAccess:\n      - '0x1010'\n      - '0x1fffff'\n"
            "  svchost:\n    SourceImage|endswith: '\\svchost.exe'\n"
            "  condition:\n" + "".join(f"    - {c}\n" for c in condition_items))


BASE = "lsass and masks and not svchost"
EQUIVALENT_FORMS = [[BASE], [BASE, BASE], [BASE, f"{BASE} and lsass"], [f"{BASE} and masks", BASE, BASE]]


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(events_strategy)
def test_equivalent_condition_lists_give_identical_measurements(spec):
    rows = _rows(spec)
    conn, _ = load_events(rows)
    expected = [{"GrantedAccess": "0x1fffff"}]
    results = []
    for form in EQUIVALENT_FORMS:
        alerts = run_rule(conn, "r", convert_rule(_rule(form)))
        scored = score_scenario("s", alerts, expected)
        results.append((len(alerts), scored.detected, scored.true_positive_alerts,
                        sorted(a["_rulegate_event"] for a in alerts), concentration(alerts)))
    assert all(r == results[0] for r in results)
    # and the count is the number of distinct events that satisfy the base condition
    truth = sum(1 for r in rows if r["TargetImage"].endswith("\\lsass.exe")
                and r["GrantedAccess"] in ("0x1010", "0x1fffff") and not r["SourceImage"].endswith("\\svchost.exe"))
    assert results[0][0] == truth
