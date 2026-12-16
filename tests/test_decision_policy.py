"""v0.4 decision policy for a rule judged on its own absolute performance.

PASS only when the data are sufficient and every check passes; FAIL when the rule is silent
on every applicable labelled scenario, breaks a mandatory check or exceeds the false-positive
budget on its lower bound; INCONCLUSIVE when the data are missing, unrepresentative or too
uncertain; ERROR when the rule, the configuration, the data or the run is invalid. Under the
strict policy only PASS exits 0. Missing evidence never reads as quality.
"""

import pytest
import yaml

from rulegate import demo
from rulegate.corpora import BenignCorpus
from rulegate.datasets import Scenario
from rulegate.gate import (
    ABSOLUTE_GATING,
    GateError,
    Inputs,
    LoadedScenario,
    _decide,
    absolute_checks,
    compare_rules,
    gate_settings,
    load_rule_version,
    must_not_alert_check,
    read_rule_file,
    recall_check,
    regression_check,
    silence_check,
)
from rulegate.verdict import exit_code

RULE = """title: Policy test rule
logsource: {category: process_access, product: windows}
detection:
    selection:
        TargetImage|endswith: '\\lsass.exe'
        GrantedAccess: '0x1010'
    condition: selection
level: high
"""

BROKEN = RULE.replace("GrantedAccess", "GrantedAcess")  # unknown field: invalid rule


def _scenario(ident, split="heldout", source_type="public_attack", cluster=None):
    s = Scenario(ident, f"{ident}.jsonl", "0" * 64, source_type, "T1003.001", "file:///x",
                 split=split, cluster=cluster or ident)
    return LoadedScenario(s, [], {}, set(), 0)


def _row(ident, detected=True, expected=1, background=1, violations=0, absent=()):
    return {"id": ident, "detected": detected, "expected_events": expected,
            "must_not_alert_events": background, "must_not_alert_alerts": violations,
            "_violations": [f"{ident}-v{i}" for i in range(violations)],
            "fields_absent_from_data": list(absent)}


def _corpus(category="validated_benign", n=60_000, hosts=3):
    c = BenignCorpus("benign", category, "test", "s", "l")
    c.events = [{}] * n
    c.hosts = {f"h{i}": {"events": n // hosts, "hours": 168.0} for i in range(hosts)}
    return c


def _case(rows=None, scenarios=None, alerts=0, corpus="validated_benign", rule=RULE, corpora=True):
    """Absolute verdict of one rule on fabricated measurements: (verdict, checks by name)."""
    scenarios = scenarios or {f"s{i}": {} for i in range(19)}
    loaded = [_scenario(i, **kw) for i, kw in scenarios.items()]
    rows = rows if rows is not None else [_row(i) for i in scenarios]
    benign = [_corpus(corpus)] if corpora else []
    measured = {"scenarios": rows,
                "benign": [{"corpus": "benign", "alerts": alerts, "per_host_alerts":
                            {f"h{i}": alerts // 3 for i in range(3)} if alerts else {}, "groups": alerts}
                           for _ in benign]}
    version = load_rule_version("candidate", "rules/candidate.yml", rule)
    checks = absolute_checks(version, measured, Inputs(loaded, benign), gate_settings({}))
    verdict, _code = _decide(checks, ABSOLUTE_GATING, "strict")
    return verdict.value, {c["check"]: c for c in checks}


def test_pass_needs_sufficient_data_and_every_check():
    verdict, c = _case()  # 19 held-out clusters detected, labelled background, 60k validated events
    assert verdict == "PASS"
    assert {k: v["verdict"] for k, v in c.items()} == dict.fromkeys(
        ("validity", "silence", "must_not_alert", "recall", "false_positive_rate"), "PASS")


# Each row: a defect, the check that must catch it, the verdict of that check and of the rule.
POLICY_MATRIX = [
    # FAIL: silent on applicable labelled scenarios (here recall alone would be INCONCLUSIVE)
    ("silent", dict(scenarios={"a": {}, "b": {"split": "dev"}},
                    rows=[_row("a", False), _row("b", False)]), "silence", "FAIL", "FAIL"),
    # FAIL: a mandatory check is broken (labelled background activity alerted)
    ("background alert", dict(rows=[_row(f"s{i}", violations=int(i == 0)) for i in range(19)]),
     "must_not_alert", "FAIL", "FAIL"),
    # FAIL: false-positive budget exceeded on the lower bound (30 alerts on 60k = 5 per 10k)
    ("fp over budget", dict(alerts=30), "false_positive_rate", "FAIL", "FAIL"),
    # INCONCLUSIVE: statistical uncertainty (10 clusters, all detected: lower bound 0.74 < 0.85)
    ("uncertain recall", dict(scenarios={f"s{i}": {} for i in range(10)}), "recall", "INCONCLUSIVE",
     "INCONCLUSIVE"),
    # INCONCLUSIVE: the mandatory check had nothing to look at
    ("no background label", dict(rows=[_row(f"s{i}", background=0) for i in range(19)]),
     "must_not_alert", "INCONCLUSIVE", "INCONCLUSIVE"),
    # INCONCLUSIVE: unrepresentative benign data (presumed benign cannot support PASS)
    ("presumed benign", dict(corpus="presumed_benign"), "false_positive_rate", "INCONCLUSIVE", "INCONCLUSIVE"),
    # INCONCLUSIVE: no benign data at all
    ("no benign corpus", dict(corpora=False), "false_positive_rate", "INCONCLUSIVE", "INCONCLUSIVE"),
    # INCONCLUSIVE: silence explained only by fields the data do not carry
    ("fields absent", dict(rows=[_row(f"s{i}", False, absent=("GrantedAccess",)) for i in range(19)]),
     "silence", "INCONCLUSIVE", "INCONCLUSIVE"),
    # INCONCLUSIVE: no scenario holds its expected events (annotation or data defect)
    ("no applicable scenario", dict(rows=[_row(f"s{i}", False, expected=0) for i in range(19)]),
     "silence", "INCONCLUSIVE", "INCONCLUSIVE"),
    # INCONCLUSIVE: only synthetic fixtures (never evidence of detection)
    ("synthetic only", dict(scenarios={f"s{i}": {"source_type": "synthetic"} for i in range(19)}),
     "recall", "INCONCLUSIVE", "INCONCLUSIVE"),
    # INCONCLUSIVE: held-out data missing, dev data cannot support a verdict
    ("dev only", dict(scenarios={f"s{i}": {"split": "dev"} for i in range(19)}), "recall",
     "INCONCLUSIVE", "INCONCLUSIVE"),
    # ERROR: invalid rule
    ("invalid rule", dict(rule=BROKEN), "validity", "ERROR", "ERROR"),
    # Order ERROR > FAIL > INCONCLUSIVE: a FAIL is never hidden by missing data
    ("fail and missing data", dict(alerts=30, rows=[_row(f"s{i}", background=0) for i in range(19)]),
     "false_positive_rate", "FAIL", "FAIL"),
]


@pytest.mark.parametrize(("case", "kwargs", "check", "check_verdict", "verdict"), POLICY_MATRIX,
                         ids=[row[0] for row in POLICY_MATRIX])
def test_policy_matrix(case, kwargs, check, check_verdict, verdict):
    got, checks = _case(**kwargs)
    assert checks[check]["verdict"] == check_verdict, checks[check]
    assert got == verdict


@pytest.mark.parametrize(("verdict", "strict", "fail", "warn"), [
    ("PASS", 0, 0, 0), ("FAIL", 1, 1, 1), ("INCONCLUSIVE", 3, 1, 0), ("ERROR", 2, 2, 2)])
def test_only_pass_merges_under_strict(verdict, strict, fail, warn):
    assert (exit_code(verdict, "strict"), exit_code(verdict, "fail"), exit_code(verdict, "warn")) == \
        (strict, fail, warn)


def test_invalid_configuration_is_an_error():
    with pytest.raises(GateError):
        gate_settings({"gate": {"new_rule": "maybe"}})
    with pytest.raises(GateError):
        gate_settings({"gate": {"silence": "off"}})  # no setting turns the silence check off


# --- each check on its own ----------------------------------------------------------------

def test_silence_check_counts_only_applicable_scenarios():
    loaded = {i: _scenario(i, split="dev", source_type=t) for i, t in
              (("a", "public_attack"), ("b", "synthetic"), ("c", "public_attack"))}
    rows = [_row("a", False), _row("b", True), _row("c", True, expected=0)]
    r = silence_check(rows, loaded)
    assert (r["verdict"], r["applicable"], r["detected"]) == ("PASS", 2, 1)
    assert r["by_source"] == {"public_attack": 1, "synthetic": 1}
    mixed = silence_check([_row("a", False, absent=("x",)), _row("b", False)], loaded)
    assert mixed["verdict"] == "FAIL" and mixed["silent_on"] == ["b"]  # "a" is explained, "b" is not
    assert silence_check([], loaded)["verdict"] == "INCONCLUSIVE"


def test_recall_ignores_scenarios_without_expected_events():
    loaded = {f"s{i}": _scenario(f"s{i}") for i in range(20)}
    rows = [_row(f"s{i}", True) for i in range(19)] + [_row("s19", False, expected=0)]
    r = recall_check(rows, loaded, gate_settings({}))
    assert r["verdict"] == "PASS" and r["scenarios"] == 19 and r["not_applicable"] == ["s19"]
    assert "not counted" in r["reasons"][-1]
    none = recall_check([_row(f"s{i}", False, expected=0) for i in range(3)], loaded, gate_settings({}))
    assert none["verdict"] == "INCONCLUSIVE" and none["not_applicable"] == ["s0", "s1", "s2"]


def test_must_not_alert_without_labelled_background_is_inconclusive():
    s = gate_settings({})
    assert must_not_alert_check([_row("a", background=0)], s)["verdict"] == "INCONCLUSIVE"
    assert must_not_alert_check([_row("a", background=0)], s, baseline=[_row("a")])["verdict"] == "INCONCLUSIVE"
    assert must_not_alert_check([_row("a", background=2)], s)["labelled_events"] == 2
    assert must_not_alert_check([_row("a", violations=1)], s)["verdict"] == "FAIL"


def test_regression_without_applicable_scenario_is_inconclusive():
    s = gate_settings({})
    loaded = {"a": _scenario("a")}
    assert regression_check([_row("a")], [_row("a")], loaded, s)["verdict"] == "PASS"
    assert regression_check([_row("a")], [_row("a", False)], loaded, s)["verdict"] == "FAIL"
    empty = regression_check([], [], {}, s)
    assert empty["verdict"] == "INCONCLUSIVE" and "shows nothing" in empty["reasons"][0]


# --- end to end on the synthetic demo data --------------------------------------------------

@pytest.fixture(scope="module")
def demo_cfg(tmp_path_factory):
    out = tmp_path_factory.mktemp("policy demo")
    cfg = yaml.safe_load(demo.build_data(out).read_text(encoding="utf-8"))
    demo._fetch_all(cfg)
    return cfg, out


def test_new_quiet_rule_no_longer_passes_on_missing_evidence(demo_cfg):
    """A new rule that raises no benign alert passed in 0.3 (compared with nothing). In 0.4 it is
    judged on its own evidence: synthetic recall and 728 benign events support no PASS."""
    cfg, out = demo_cfg
    absent = load_rule_version("baseline", "rules/new.yml", None)
    rule = out / "rules" / "tighten-backup-agent.yml"
    candidate = load_rule_version("candidate", "rules/new.yml", read_rule_file(rule))
    old = compare_rules({**cfg, "gate": {"new_rule": "differential"}}, absent, candidate)
    assert (old["verdict"], old["exit_code"]) == ("PASS", 0)
    new = compare_rules(cfg, absent, candidate)
    assert (new["verdict"], new["exit_code"]) == ("INCONCLUSIVE", 3)
    checks = {c["check"]: c["verdict"] for c in new["checks"]}
    assert checks == {"validity": "PASS", "silence": "PASS", "must_not_alert": "PASS",
                      "recall": "INCONCLUSIVE", "false_positive_rate": "INCONCLUSIVE"}
    warn = compare_rules({**cfg, "gate": {"inconclusive_policy": "warn"}}, absent, candidate)
    assert (warn["verdict"], warn["exit_code"]) == ("INCONCLUSIVE", 0)  # the verdict is kept


def test_recall_leaves_out_scenarios_missing_a_rule_field_whatever_the_outcome():
    """Leaving out only the missed ones would inflate recall: both outcomes are left out."""
    loaded = {f"s{i}": _scenario(f"s{i}") for i in range(21)}
    rows = ([_row(f"s{i}", True) for i in range(19)] + [_row("s19", False, absent=("GrantedAccess",)),
                                                        _row("s20", True, absent=("GrantedAccess",))])
    r = recall_check(rows, loaded, gate_settings({}))
    assert r["scenarios"] == 19 and r["not_applicable"] == ["s19", "s20"] and "lack a field" in r["reasons"][-1]
