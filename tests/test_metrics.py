import pytest
from conftest import ROOT

from rulegate.evaluate import load_config
from rulegate.metrics import (
    FP_NO_CORPUS,
    Recall,
    concentration,
    fp_status,
    matches,
    poisson_lower,
    poisson_upper,
    recall,
    score_scenario,
)

EXPECTED = [{
    "EventID": 10,
    "SourceImage|endswith": "\\powershell.exe",
    "TargetImage|endswith": "\\lsass.exe",
    "GrantedAccess": "0x1010",
}]
EXPECTED_EVENT = {"EventID": 10, "SourceImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\PowerShell.exe",
                  "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1010"}
OTHER_EVENT = {"EventID": 10, "SourceImage": "C:\\Windows\\system32\\svchost.exe",
               "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": "0x1010"}


def test_matches_is_case_insensitive():
    assert matches(EXPECTED_EVENT, EXPECTED[0])
    assert matches({**EXPECTED_EVENT, "GrantedAccess": "0X1010"}, EXPECTED[0])
    assert matches({k.lower(): v for k, v in EXPECTED_EVENT.items()}, EXPECTED[0])
    assert not matches({**EXPECTED_EVENT, "EventID": 1}, EXPECTED[0])
    assert not matches({"EventID": 10}, EXPECTED[0])


def test_alert_on_unexpected_event_is_not_a_true_positive():
    result = score_scenario("s", [OTHER_EVENT], EXPECTED)
    assert not result.detected
    assert result.unexpected_alerts == 1
    result = score_scenario("s", [OTHER_EVENT, EXPECTED_EVENT], EXPECTED)
    assert result.detected and result.true_positive_alerts == 1


def test_recall_shows_fraction_and_percentage():
    hits = [score_scenario(f"s{i}", [EXPECTED_EVENT] if i < 2 else [], EXPECTED) for i in range(3)]
    rc = recall(hits)
    assert rc.fraction == "2/3"
    assert rc.display() == "2/3 (66.7%)"
    assert rc.status(0.85) == "INCONCLUSIVE"  # upper bound 0.983: 3 scenarios prove nothing
    assert recall(hits[:2]).status(0.85) == "INCONCLUSIVE"  # 2/2, lower bound 0.224
    assert recall([]).status(0.85) == "N/A"


@pytest.mark.parametrize("detected, applicable, expected", [
    (19, 19, "PASS"),          # lower bound 0.854131 >= 0.85: the smallest all-detected PASS
    (18, 18, "INCONCLUSIVE"),  # lower bound 0.846682
    (0, 5, "FAIL"),            # upper bound 0.4507 < 0.85
    (5, 10, "FAIL"),           # upper bound 0.7776
    (15, 16, "INCONCLUSIVE"),  # bounds 0.7360 to 0.9968
])
def test_recall_status_uses_exact_one_sided_bounds(detected, applicable, expected):
    rc = Recall(detected, applicable)
    assert rc.status(0.85) == expected


def test_thresholds_are_read_from_config():
    th = load_config(ROOT / "rulegate.yaml")["thresholds"]
    assert th == {"recall_min": 0.85, "fp_per_10k_max": 2, "min_benign_events": 15000}


def test_fp_without_benign_corpus_is_inconclusive_never_pass():
    fp = fp_status(0, 0, 2, 15000, corpus=False)
    assert fp.status == FP_NO_CORPUS == "INCONCLUSIVE (no benign corpus)"


def test_fp_small_corpus_is_inconclusive_with_rule_of_three_bound():
    fp = fp_status(0, 10_000, 2, 15000)
    assert fp.status == "INCONCLUSIVE (N=10000 < 15000)"
    assert fp.upper_bound_per_10k == pytest.approx(3.0, abs=0.01)  # ~3/N per event


def test_fp_boundaries_use_the_poisson_bounds():
    assert fp_status(0, 14_999, 2, 15000).status == "INCONCLUSIVE (N=14999 < 15000)"
    assert fp_status(0, 15_000, 2, 15000).status == "PASS"  # upper 1.997 per 10k
    assert fp_status(3, 15_000, 2, 15000).status.startswith("INCONCLUSIVE")  # 0.55 to 5.17
    assert fp_status(6, 15_000, 2, 15000).status.startswith("INCONCLUSIVE")  # lower 1.74
    assert fp_status(7, 15_000, 2, 15000).status == "FAIL"  # lower 2.19 per 10k
    assert fp_status(1, 20_000, 2, 15000).status.startswith("INCONCLUSIVE")  # upper 2.37 per 10k
    assert fp_status(1, 30_000, 2, 15000).status == "PASS"  # upper 1.58 per 10k


def test_fp_invalid_corpus_is_inconclusive_even_when_large():
    fp = fp_status(0, 50_000, 2, 15000, invalid_reason="positive control absent")
    assert fp.status == "INCONCLUSIVE (invalid corpus: positive control absent)"


@pytest.mark.parametrize("k, upper, lower", [
    (0, 3.00, 0.0), (1, 4.74, 0.05), (2, 6.30, 0.36), (3, 7.75, 0.82),
    (4, 9.15, 1.37), (5, 10.51, 1.97), (10, 16.96, 5.43),
])
def test_poisson_bounds_match_protocol_table(k, upper, lower):
    assert poisson_upper(k) == pytest.approx(upper, abs=0.006)
    assert poisson_lower(k) == pytest.approx(lower, abs=0.006)


def test_three_matches_on_15000_no_longer_pass_audit_point_6():
    # A = 3 on N = 15,000: the point estimate is exactly the budget, the upper bound is not.
    fp = fp_status(3, 15_000, 2, 15000)
    assert fp.per_10k == 2.0
    assert fp.upper_bound_per_10k == pytest.approx(5.17, abs=0.01)
    assert fp.status != "PASS"


def test_concentration_flags_single_source():
    one_host = [{"Computer": "host-a", "SourceImage": f"C:\\p{i}.exe", "GrantedAccess": "0x1010"} for i in range(3)]
    assert concentration(one_host)["concentrated"]
    spread = [{"Computer": f"host-{i}", "SourceImage": f"C:\\p{i}.exe", "GrantedAccess": "0x1010"} for i in range(4)]
    result = concentration(spread)
    assert not result["concentrated"]
    assert result["by_host"][0]["share"] == 0.25
    assert concentration([]) == {"by_host": [], "by_process": [], "by_process_access": [], "concentrated": False}
