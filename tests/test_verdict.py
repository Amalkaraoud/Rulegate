import pytest

from rulegate.verdict import EXIT_ERROR, EXIT_FAIL, EXIT_INCONCLUSIVE, EXIT_PASS, Verdict, exit_code, worst


def test_worst_orders_pass_inconclusive_fail_error():
    assert worst(["PASS", "PASS"]) is Verdict.PASS
    assert worst(["PASS", "INCONCLUSIVE"]) is Verdict.INCONCLUSIVE
    assert worst([Verdict.INCONCLUSIVE, "FAIL"]) is Verdict.FAIL
    assert worst(["FAIL", "ERROR", "PASS"]) is Verdict.ERROR
    assert str(Verdict.FAIL) == "FAIL" and Verdict.ERROR.severity == 3


def test_nothing_checked_is_an_error_never_a_pass():
    assert worst([]) is Verdict.ERROR


@pytest.mark.parametrize("verdict, policy, code", [
    ("PASS", "strict", EXIT_PASS), ("FAIL", "warn", EXIT_FAIL), ("ERROR", "warn", EXIT_ERROR),
    ("INCONCLUSIVE", "strict", EXIT_INCONCLUSIVE), ("INCONCLUSIVE", "fail", EXIT_FAIL),
    ("INCONCLUSIVE", "warn", EXIT_PASS),
])
def test_exit_codes(verdict, policy, code):
    assert exit_code(verdict, policy) == code


def test_unknown_policy_and_verdict_are_rejected():
    with pytest.raises(ValueError, match="inconclusive_policy"):
        exit_code("PASS", "lenient")
    with pytest.raises(ValueError):
        worst(["MAYBE"])
