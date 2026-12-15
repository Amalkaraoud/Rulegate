"""Exact bounds against reference values computed with SciPy 1.x (scipy.stats.beta.ppf and
scipy.stats.chi2.ppf), plus property tests. SciPy is not a dependency: the values are
copied here once."""

import math

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from rulegate.stats import (
    beta_i,
    beta_ppf,
    clopper_pearson,
    events_needed,
    gamma_p,
    gamma_ppf,
    overdispersion,
    poisson_bounds,
    rate_bounds,
)


@pytest.mark.parametrize("k, n, lower, upper", [
    (3, 3, 0.368403, 1.0),
    (16, 16, 0.829250, 1.0),
    (15, 16, 0.736043, 0.996799),
    (9, 9, 0.716871, 1.0),
    (19, 19, 0.854131, 1.0),
    (5, 10, 0.222441, 0.777559),
    (0, 5, 0.0, 0.450720),
])
def test_clopper_pearson_matches_scipy(k, n, lower, upper):
    lo, hi = clopper_pearson(k, n)
    assert lo == pytest.approx(lower, abs=2e-6)
    assert hi == pytest.approx(upper, abs=2e-6)


@pytest.mark.parametrize("count, upper, lower", [
    (0, 2.995732, 0.0), (1, 4.743865, 0.051293), (2, 6.295794, 0.355362),
    (3, 7.753657, 0.817691), (5, 10.513035, 1.970150),
    (0.5, 3.907364, 0.001966), (2.7, 7.323507, 0.667840),
    (6435, 6568.523927, 6303.623344), (100.25, 118.349744, 84.368706),
])
def test_poisson_bounds_match_scipy(count, upper, lower):
    lo, hi = poisson_bounds(count)
    assert hi == pytest.approx(upper, rel=2e-6)
    assert lo == pytest.approx(lower, rel=2e-5, abs=2e-6)


def test_rule_of_three_and_sample_sizes():
    assert events_needed(0, 2) == 14_979   # the 15,000 of the lab protocol is this, rounded
    assert events_needed(3, 2) == 38_769
    with pytest.raises(ValueError):
        events_needed(0, 0)


def test_rate_bounds_scale_and_phi():
    b = rate_bounds(3, 15_000)
    assert b.per_10k == 2.0
    assert b.lower_per_10k == pytest.approx(0.545, abs=1e-3)
    assert b.upper_per_10k == pytest.approx(5.169, abs=1e-3)
    wide = rate_bounds(3, 15_000, phi=2.0)
    assert wide.upper_per_10k > b.upper_per_10k and wide.lower_per_10k < b.lower_per_10k
    empty = rate_bounds(1, 0)
    assert empty.per_10k is None and empty.upper_per_10k is None


def test_overdispersion():
    assert overdispersion({}) == 1.0
    assert overdispersion({"a": (100, 5)}) == 1.0               # one host: nothing to estimate
    assert overdispersion({"a": (100, 0), "b": (100, 0)}) == 1.0  # no alert
    assert overdispersion({"a": (100, 5), "b": (100, 5)}) == 1.0  # perfectly even
    clustered = overdispersion({"a": (100, 20), "b": (100, 0), "c": (100, 0), "d": (0, 0)})
    assert clustered == pytest.approx(20.0)  # X^2 = 40 over 2 degrees of freedom


def test_special_functions_edges_and_errors():
    assert gamma_p(2.0, 0.0) == 0.0
    assert gamma_p(1.0, 1.0) == pytest.approx(1 - math.exp(-1))
    assert gamma_p(1.0, 50.0) == pytest.approx(1.0)   # continued-fraction branch
    assert beta_i(2.0, 3.0, 0.0) == 0.0 and beta_i(2.0, 3.0, 1.0) == 1.0
    assert beta_i(1.0, 1.0, 0.3) == pytest.approx(0.3)
    assert beta_i(2.0, 2.0, 0.9) == pytest.approx(3 * 0.81 - 2 * 0.729)  # symmetric branch
    assert gamma_ppf(0.5, 1.0) == pytest.approx(math.log(2), rel=1e-9)
    assert beta_ppf(0.25, 1.0, 1.0) == pytest.approx(0.25, rel=1e-9)
    for bad in (lambda: gamma_p(0, 1), lambda: beta_i(0, 1, 0.5), lambda: clopper_pearson(3, 2),
                lambda: clopper_pearson(0, 0), lambda: poisson_bounds(-1), lambda: clopper_pearson(1, 2, 1.0),
                lambda: poisson_bounds(1, 0.4)):
        with pytest.raises(ValueError):
            bad()


@settings(max_examples=150, deadline=None)
@given(n=st.integers(1, 400), data=st.data(), conf=st.sampled_from([0.8, 0.9, 0.95, 0.99]))
def test_clopper_pearson_properties(n, data, conf):
    k = data.draw(st.integers(0, n))
    lo, hi = clopper_pearson(k, n, conf)
    assert 0.0 <= lo <= k / n <= hi <= 1.0
    # Defining property: P(X >= k | p = lo) = alpha and P(X <= k | p = hi) = alpha.
    alpha = 1 - conf
    if k > 0:
        assert beta_i(k, n - k + 1, lo) == pytest.approx(alpha, abs=1e-7)
    if k < n:
        assert 1 - beta_i(k + 1, n - k, hi) == pytest.approx(alpha, abs=1e-7)
    # Higher confidence widens the interval.
    lo99, hi99 = clopper_pearson(k, n, 0.995)
    assert lo99 <= lo + 1e-12 and hi99 >= hi - 1e-12


@settings(max_examples=150, deadline=None)
@given(count=st.integers(0, 5_000), conf=st.sampled_from([0.8, 0.95, 0.99]))
def test_poisson_bounds_properties(count, conf):
    lo, hi = poisson_bounds(count, conf)
    assert 0.0 <= lo <= count <= hi
    alpha = 1 - conf
    # P(X >= count | lo) = alpha via the gamma relation; P(X <= count | hi) = alpha.
    if count > 0:
        assert gamma_p(count, lo) == pytest.approx(alpha, abs=1e-7)
    assert 1 - gamma_p(count + 1, hi) == pytest.approx(alpha, abs=1e-7)
    lo_next, hi_next = poisson_bounds(count + 1, conf)
    assert lo_next >= lo and hi_next >= hi


@settings(max_examples=100, deadline=None)
@given(alerts=st.integers(0, 50), budget=st.floats(0.5, 20))
def test_events_needed_is_the_smallest_passing_n(alerts, budget):
    n = events_needed(alerts, budget)
    assert rate_bounds(alerts, n).upper_per_10k <= budget + 1e-9
    assert rate_bounds(alerts, n - 1).upper_per_10k > budget - 1e-9
