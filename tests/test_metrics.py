import pytest

from rulegate.evaluate import load_config
from rulegate.metrics import (
    FP_NO_CORPUS,
    concentration,
    fp_status,
    matches,
    poisson_lower,
    poisson_upper,
    recall,
    score_scenario,
)

from conftest import ROOT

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
    assert rc.status(0.85) == "FAIL"
    assert recall(hits[:2]).status(0.85) == "PASS"
    assert recall([]).status(0.85) == "N/A"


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


def test_fp_option_a_boundaries_are_exact():
    assert fp_status(0, 14_999, 2, 15000).status == "INCONCLUSIVE (N=14999 < 15000)"
    assert fp_status(3, 15_000, 2, 15000).status == "PASS"  # exactly 2.0 per 10k
    assert fp_status(4, 15_000, 2, 15000).status == "FAIL"  # 2.67 per 10k
    assert fp_status(4, 20_000, 2, 15000).status == "PASS"  # 2.0 per 10k
    assert fp_status(5, 20_000, 2, 15000).status == "FAIL"  # 2.5 per 10k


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


def test_poisson_bounds_are_indicators_only():
    # A = 3 on N = 15,000: PASS although the upper bound is above the threshold.
    fp = fp_status(3, 15_000, 2, 15000)
    assert fp.status == "PASS"
    assert fp.upper_bound_per_10k == pytest.approx(5.17, abs=0.01)


def test_concentration_flags_single_source():
    one_host = [{"Computer": "host-a", "SourceImage": f"C:\\p{i}.exe", "GrantedAccess": "0x1010"} for i in range(3)]
    assert concentration(one_host)["concentrated"]
    spread = [{"Computer": f"host-{i}", "SourceImage": f"C:\\p{i}.exe", "GrantedAccess": "0x1010"} for i in range(4)]
    result = concentration(spread)
    assert not result["concentrated"]
    assert result["by_host"][0]["share"] == 0.25
    assert concentration([]) == {"by_host": [], "by_process": [], "by_process_access": [], "concentrated": False}
