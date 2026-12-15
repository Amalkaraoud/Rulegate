"""Verdicts, their order, and the mapping to process exit codes.

A rule's verdict is the worst verdict of its checks, ordered ERROR > FAIL >
INCONCLUSIVE > PASS. An ERROR can never be turned into PASS by any policy.

Exit codes (documented in docs/CLI.md):

====  ============  ===========================================================
code  verdict       meaning
====  ============  ===========================================================
0     PASS          every gating check passed (or INCONCLUSIVE under ``warn``)
1     FAIL          a gating check failed (or INCONCLUSIVE under ``fail``)
2     ERROR         invalid input, invalid rule, unreadable data, internal error
3     INCONCLUSIVE  the data cannot support a decision (policy ``strict``)
====  ============  ===========================================================
"""

from __future__ import annotations

from collections.abc import Iterable
from enum import StrEnum


class Verdict(StrEnum):
    PASS = "PASS"  # noqa: S105 # a verdict name, not a password
    INCONCLUSIVE = "INCONCLUSIVE"
    FAIL = "FAIL"
    ERROR = "ERROR"

    @property
    def severity(self) -> int:
        return _ORDER[self]

    def __str__(self) -> str:
        return self.value


_ORDER = {Verdict.PASS: 0, Verdict.INCONCLUSIVE: 1, Verdict.FAIL: 2, Verdict.ERROR: 3}

POLICIES = ("strict", "fail", "warn")

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_ERROR = 2
EXIT_INCONCLUSIVE = 3


def worst(verdicts: Iterable[Verdict | str]) -> Verdict:
    """Worst verdict; an empty input is an ERROR (nothing was checked)."""
    items = [Verdict(v) for v in verdicts]
    if not items:
        return Verdict.ERROR
    return max(items, key=lambda v: v.severity)


def exit_code(verdict: Verdict | str, policy: str = "strict") -> int:
    """Exit code for an overall verdict under an INCONCLUSIVE policy."""
    if policy not in POLICIES:
        raise ValueError(f"unknown inconclusive_policy {policy!r}; use one of {', '.join(POLICIES)}")
    v = Verdict(verdict)
    if v is Verdict.PASS:
        return EXIT_PASS
    if v is Verdict.FAIL:
        return EXIT_FAIL
    if v is Verdict.ERROR:
        return EXIT_ERROR
    return {"strict": EXIT_INCONCLUSIVE, "fail": EXIT_FAIL, "warn": EXIT_PASS}[policy]
