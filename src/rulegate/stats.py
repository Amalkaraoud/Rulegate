"""Exact interval estimates used by every RuleGate verdict.

No third-party dependency: the regularized incomplete gamma and beta functions are
computed with the classic series and continued-fraction expansions, and quantiles are
found by bisection, which is slow but monotone and exact to double precision. The
values are cross-checked in the test suite against reference values computed with
SciPy (``scipy.stats.beta.ppf`` and ``scipy.stats.chi2.ppf``).

Formulas (one-sided, confidence ``c``, ``alpha = 1 - c``):

* Clopper-Pearson for a binomial proportion ``k/n``:
  ``LB = Beta^-1(alpha; k, n-k+1)`` (0 if k = 0),
  ``UB = Beta^-1(c; k+1, n-k)`` (1 if k = n).
* Exact Poisson bounds on a count ``a`` (``a`` may be fractional after an
  over-dispersion correction):
  ``U(a) = Gamma^-1(c; a+1)`` (equal to ``chi2.ppf(c, 2a+2)/2``),
  ``L(a) = Gamma^-1(alpha; a)`` (0 if a = 0).
"""

from __future__ import annotations

import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass

_EPS = 1e-16
_TINY = 1e-300
_MAX_ITER = 10_000


def _check_confidence(confidence: float) -> None:
    if not 0.5 <= confidence < 1:
        raise ValueError(f"confidence must be in [0.5, 1), got {confidence}")


# --- regularized incomplete gamma -------------------------------------------------

def _gamma_series(s: float, x: float) -> float:
    term = total = 1.0 / s
    a = s
    for _ in range(_MAX_ITER):
        a += 1.0
        term *= x / a
        total += term
        if abs(term) < abs(total) * _EPS:
            break
    return total * math.exp(-x + s * math.log(x) - math.lgamma(s))


def _gamma_cf(s: float, x: float) -> float:
    b = x + 1.0 - s
    c = 1.0 / _TINY
    d = 1.0 / b
    h = d
    for i in range(1, _MAX_ITER):
        an = -i * (i - s)
        b += 2.0
        d = an * d + b
        d = _TINY if abs(d) < _TINY else d
        c = b + an / c
        c = _TINY if abs(c) < _TINY else c
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < _EPS:
            break
    return math.exp(-x + s * math.log(x) - math.lgamma(s)) * h


def gamma_p(s: float, x: float) -> float:
    """Regularized lower incomplete gamma P(s, x), for s > 0 and x >= 0."""
    if s <= 0:
        raise ValueError("s must be positive")
    if x <= 0:
        return 0.0
    if x < s + 1.0:
        return min(1.0, _gamma_series(s, x))
    return max(0.0, 1.0 - _gamma_cf(s, x))


# --- regularized incomplete beta --------------------------------------------------

def _beta_cf(a: float, b: float, x: float) -> float:
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    d = _TINY if abs(d) < _TINY else d
    d = 1.0 / d
    h = d
    for m in range(1, _MAX_ITER):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        d = _TINY if abs(d) < _TINY else d
        c = 1.0 + aa / c
        c = _TINY if abs(c) < _TINY else c
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        d = _TINY if abs(d) < _TINY else d
        c = 1.0 + aa / c
        c = _TINY if abs(c) < _TINY else c
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < _EPS:
            break
    return h


def beta_i(a: float, b: float, x: float) -> float:
    """Regularized incomplete beta I_x(a, b), for a, b > 0 and 0 <= x <= 1."""
    if a <= 0 or b <= 0:
        raise ValueError("a and b must be positive")
    if x <= 0:
        return 0.0
    if x >= 1:
        return 1.0
    log_front = (math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
                 + a * math.log(x) + b * math.log1p(-x))
    front = math.exp(log_front)
    if x < (a + 1.0) / (a + b + 2.0):
        return min(1.0, front * _beta_cf(a, b, x) / a)
    return max(0.0, 1.0 - front * _beta_cf(b, a, 1.0 - x) / b)


# --- quantiles by bisection --------------------------------------------------------

def _bisect(f: Callable[[float], float], target: float, lo: float, hi: float) -> float:
    """x in [lo, hi] with f(x) = target, f non-decreasing."""
    for _ in range(200):
        mid = (lo + hi) / 2
        if mid in (lo, hi):
            break
        if f(mid) < target:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def gamma_ppf(q: float, s: float) -> float:
    """Quantile of the Gamma(s, 1) distribution."""
    hi = s + 20.0 * math.sqrt(s + 1.0) + 20.0
    while gamma_p(s, hi) < q:
        hi *= 2
    return _bisect(lambda x: gamma_p(s, x), q, 0.0, hi)


def beta_ppf(q: float, a: float, b: float) -> float:
    """Quantile of the Beta(a, b) distribution."""
    return _bisect(lambda x: beta_i(a, b, x), q, 0.0, 1.0)


# --- interval estimates ---------------------------------------------------------------

def clopper_pearson(k: int, n: int, confidence: float = 0.95) -> tuple[float, float]:
    """One-sided exact bounds (lower, upper) on a binomial proportion k/n."""
    _check_confidence(confidence)
    if n <= 0 or k < 0 or k > n:
        raise ValueError(f"need 0 <= k <= n and n > 0, got k={k}, n={n}")
    alpha = 1 - confidence
    lower = 0.0 if k == 0 else beta_ppf(alpha, k, n - k + 1)
    upper = 1.0 if k == n else beta_ppf(confidence, k + 1, n - k)
    return lower, upper


def poisson_bounds(count: float, confidence: float = 0.95) -> tuple[float, float]:
    """One-sided exact bounds (lower, upper) on a Poisson mean after observing ``count``.

    ``count`` may be fractional (quasi-Poisson scaling by an over-dispersion factor).
    """
    _check_confidence(confidence)
    if count < 0:
        raise ValueError("count must be non-negative")
    alpha = 1 - confidence
    upper = gamma_ppf(confidence, count + 1.0)
    lower = 0.0 if count == 0 else gamma_ppf(alpha, count)
    return lower, upper


def events_needed(alerts: int, budget_per_10k: float, confidence: float = 0.95) -> int:
    """Smallest N for which U(alerts)/N <= budget: the data needed to PASS at this count."""
    if budget_per_10k <= 0:
        raise ValueError("budget must be positive")
    return math.ceil(poisson_bounds(alerts, confidence)[1] * 10_000 / budget_per_10k)


def overdispersion(per_host: Mapping[str, tuple[int, int]]) -> float:
    """Pearson over-dispersion factor across hosts, phi = max(1, X^2 / (H - 1)).

    ``per_host`` maps host -> (eligible events N_h, alerts A_h). Hosts with N_h = 0 are
    ignored. With fewer than two hosts or no alert, phi = 1 (nothing to estimate).
    """
    hosts = [(n, a) for n, a in per_host.values() if n > 0]
    total_n = sum(n for n, _ in hosts)
    total_a = sum(a for _, a in hosts)
    if len(hosts) < 2 or total_a == 0:
        return 1.0
    rate = total_a / total_n
    x2 = sum((a - n * rate) ** 2 / (n * rate) for n, a in hosts)
    return max(1.0, x2 / (len(hosts) - 1))


@dataclass(frozen=True)
class RateBounds:
    alerts: int
    events: int
    phi: float
    per_10k: float | None
    lower_per_10k: float | None
    upper_per_10k: float | None


def rate_bounds(alerts: int, events: int, phi: float = 1.0, confidence: float = 0.95) -> RateBounds:
    """Bounds on the alert rate per 10,000 events, widened by ``phi`` (quasi-Poisson)."""
    if events <= 0:
        return RateBounds(alerts, events, phi, None, None, None)
    lower, upper = poisson_bounds(alerts / phi, confidence)
    scale = 10_000 * phi / events
    return RateBounds(alerts, events, phi, alerts * 10_000 / events, lower * scale, upper * scale)
