"""Scenario-level recall and false-positive rate."""

from __future__ import annotations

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

    def status(self, recall_min: float) -> str:
        if self.ratio is None:
            return "N/A"
        return "PASS" if self.ratio >= recall_min else "FAIL"


def recall(results: list[ScenarioResult]) -> Recall:
    return Recall(sum(r.detected for r in results), len(results))


@dataclass
class FalsePositives:
    status: str
    events: int
    alerts: int
    per_10k: float | None
    upper_bound_per_10k: float | None  # rule of three, used when alerts == 0


def fp_status(alerts: int, benign_events: int, fp_per_10k_max: float, min_benign_events: int) -> FalsePositives:
    """FP verdict over a benign corpus.

    * No benign corpus: INCONCLUSIVE, never PASS.
    * Fewer than ``min_benign_events``: INCONCLUSIVE. With 0 alerts on N events the
      95% upper bound on the FP rate is 3/N (rule of three), i.e. 30000/N per 10k;
      at N=15000 that is exactly 2 per 10k, the threshold.
    * Otherwise PASS if alerts per 10k <= fp_per_10k_max, else FAIL.
    """
    if benign_events <= 0:
        return FalsePositives(FP_NO_CORPUS, 0, alerts, None, None)
    per_10k = alerts * 10_000 / benign_events
    upper = 30_000 / benign_events if alerts == 0 else None
    if benign_events < min_benign_events:
        bound = f", 95% upper bound {upper:.2f}/10k" if upper is not None else ""
        return FalsePositives(
            f"INCONCLUSIVE (N={benign_events} < {min_benign_events}{bound})",
            benign_events, alerts, per_10k, upper,
        )
    status = "PASS" if per_10k <= fp_per_10k_max else "FAIL"
    return FalsePositives(status, benign_events, alerts, per_10k, upper)
