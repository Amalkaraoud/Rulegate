"""Scenario-level recall and false-positive rate."""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass
from typing import Any

FP_NO_CORPUS = "INCONCLUSIVE (no benign corpus)"


def _lookup(event: dict[str, Any], field: str) -> Any:
    """Case-insensitive field lookup, matching how the engine merges columns."""
    if field in event:
        return event[field]
    lower = field.lower()
    for key, value in event.items():
        if key.lower() == lower:
            return value
    return None


def matches(event: dict[str, Any], criteria: dict[str, Any]) -> bool:
    """True if the event satisfies every criterion (Sigma-style, case-insensitive).

    Supported keys: ``Field`` (equals), ``Field|endswith``, ``Field|startswith``,
    ``Field|contains``. A list value means "any of".
    """
    for key, wanted in criteria.items():
        field, _, modifier = key.partition("|")
        actual = _lookup(event, field)
        if actual is None:
            return False
        actual_s = str(actual).lower()
        options = wanted if isinstance(wanted, list) else [wanted]
        ok = False
        for option in options:
            opt = str(option).lower()
            if modifier == "":
                ok = actual_s == opt
            elif modifier == "endswith":
                ok = actual_s.endswith(opt)
            elif modifier == "startswith":
                ok = actual_s.startswith(opt)
            elif modifier == "contains":
                ok = opt in actual_s
            else:
                raise ValueError(f"unsupported modifier in expected criteria: {modifier!r}")
            if ok:
                break
        if not ok:
            return False
    return True


@dataclass
class ScenarioResult:
    scenario_id: str
    detected: bool
    alerts: int
    true_positive_alerts: int  # alerts on an expected event

    @property
    def unexpected_alerts(self) -> int:
        return self.alerts - self.true_positive_alerts


def score_scenario(scenario_id: str, alerts: list[dict[str, Any]], expected: list[dict[str, Any]]) -> ScenarioResult:
    """A scenario is detected only if an alert hits an *expected* event.

    Alerts on other events of an attack file do not count as true positives.
    """
    tp = sum(1 for a in alerts if any(matches(a, c) for c in expected))
    return ScenarioResult(scenario_id, tp > 0, len(alerts), tp)


@dataclass
class Recall:
    detected: int
    applicable: int

    @property
    def ratio(self) -> float | None:
        return self.detected / self.applicable if self.applicable else None

    @property
    def fraction(self) -> str:
        return f"{self.detected}/{self.applicable}"

    def display(self) -> str:
        if self.ratio is None:
            return "0/0 (n/a)"
        return f"{self.fraction} ({self.ratio * 100:.1f}%)"

    def bounds(self, confidence: float = 0.95) -> tuple[float, float] | None:
        """One-sided exact (Clopper-Pearson) lower and upper bounds on the recall."""
        if not self.applicable:
            return None
        from .stats import clopper_pearson
        return clopper_pearson(self.detected, self.applicable, confidence)

    def status(self, recall_min: float, confidence: float = 0.95) -> str:
        """PASS if the lower bound reaches recall_min, FAIL if the upper bound is below it,
        otherwise INCONCLUSIVE: a few scenarios cannot prove a high recall (audit point 6)."""
        b = self.bounds(confidence)
        if b is None:
            return "N/A"
        lower, upper = b
        if lower >= recall_min:
            return "PASS"
        if upper < recall_min:
            return "FAIL"
        return "INCONCLUSIVE"


def recall(results: list[ScenarioResult]) -> Recall:
    return Recall(sum(r.detected for r in results), len(results))


# --- Poisson bounds ----------------------------------------------------------------

def _poisson_cdf(k: int, mu: float) -> float:
    """P(X <= k) for X ~ Poisson(mu), summed in log space."""
    if mu <= 0:
        return 1.0
    log_mu = math.log(mu)
    return min(1.0, sum(math.exp(i * log_mu - mu - math.lgamma(i + 1)) for i in range(k + 1)))


def poisson_upper(k: int, confidence: float = 0.95) -> float:
    """One-sided upper bound on the Poisson mean after observing k events."""
    alpha = 1 - confidence
    lo, hi = 0.0, k + 10 * math.sqrt(k + 1) + 10
    for _ in range(100):
        mid = (lo + hi) / 2
        lo, hi = (mid, hi) if _poisson_cdf(k, mid) > alpha else (lo, mid)
    return (lo + hi) / 2


def poisson_lower(k: int, confidence: float = 0.95) -> float:
    """One-sided lower bound on the Poisson mean after observing k events."""
    if k == 0:
        return 0.0
    alpha = 1 - confidence
    lo, hi = 0.0, k + 10 * math.sqrt(k) + 10
    for _ in range(100):
        mid = (lo + hi) / 2
        lo, hi = (mid, hi) if 1 - _poisson_cdf(k - 1, mid) < alpha else (lo, mid)
    return (lo + hi) / 2


# --- FP verdict (option A) --------------------------------------------------------

@dataclass
class FalsePositives:
    status: str
    events: int  # N, the common denominator
    alerts: int  # A, matches inside N
    per_10k: float | None
    upper_bound_per_10k: float | None  # 95% one-sided, decides PASS
    lower_bound_per_10k: float | None  # 95% one-sided, decides FAIL


def fp_status(
    alerts: int,
    benign_events: int,
    fp_per_10k_max: float,
    min_benign_events: int,
    *,
    corpus: bool = True,
    invalid_reason: str | None = None,
) -> FalsePositives:
    """FP verdict over the common benign test denominator (option A).

    * No benign corpus: INCONCLUSIVE, never PASS.
    * Invalid corpus: INCONCLUSIVE, with the reason.
    * N < min_benign_events: INCONCLUSIVE.
    * Otherwise PASS if the 95% one-sided Poisson upper bound on the rate is within
      fp_per_10k_max, FAIL if the lower bound exceeds it, else INCONCLUSIVE. The v0.2
      point estimate passed 3 matches on 15,000 events (exactly 2 per 10k) although the
      upper bound is 5.2 per 10k (audit point 6); 0 matches on 15,000 events passes
      (upper bound 2.0 per 10k, the rule of three).
    """
    if not corpus:
        return FalsePositives(FP_NO_CORPUS, 0, alerts, None, None, None)
    per_10k = upper = lower = None
    if benign_events > 0:
        per_10k = alerts * 10_000 / benign_events
        upper = poisson_upper(alerts) * 10_000 / benign_events
        lower = poisson_lower(alerts) * 10_000 / benign_events
    if invalid_reason:
        status = f"INCONCLUSIVE (invalid corpus: {invalid_reason})"
    elif benign_events < min_benign_events:
        status = f"INCONCLUSIVE (N={benign_events} < {min_benign_events})"
    elif upper is not None and upper <= fp_per_10k_max:
        status = "PASS"
    elif lower is not None and lower > fp_per_10k_max:
        status = "FAIL"
    else:
        status = "INCONCLUSIVE (bounds straddle the budget)"
    return FalsePositives(status, benign_events, alerts, per_10k, upper, lower)


# --- Concentration of matches (indicator only) ------------------------------------

def _top_shares(values: list[str], top: int) -> list[dict[str, Any]]:
    counts: Counter[str] = Counter()
    display: dict[str, str] = {}
    for v in values:
        key = v.lower()
        display.setdefault(key, v)
        counts[key] += 1
    total = len(values)
    return [{"value": display[k], "count": c, "share": c / total} for k, c in counts.most_common(top)]


def concentration(alerts: list[dict[str, Any]], top: int = 5, limit: float = 0.5) -> dict[str, Any]:
    """Share of matches per host, per process and per (process, access) pair.

    ``concentrated`` is True when one host or one process holds more than ``limit``
    of the matches: the verdict then rests on a single source.
    """
    if not alerts:
        return {"by_host": [], "by_process": [], "by_process_access": [], "concentrated": False}
    hosts = [str(_lookup(a, "Computer") or "?") for a in alerts]
    procs = [str(_lookup(a, "SourceImage") or "?") for a in alerts]
    pairs = [f"{p} {_lookup(a, 'GrantedAccess') or '?'}" for a, p in zip(alerts, procs, strict=True)]
    by_host, by_process = _top_shares(hosts, top), _top_shares(procs, top)
    return {
        "by_host": by_host,
        "by_process": by_process,
        "by_process_access": _top_shares(pairs, top),
        "concentrated": by_host[0]["share"] > limit or by_process[0]["share"] > limit,
    }
