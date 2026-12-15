# ADR 0001: The differential gate decides first

- Status: accepted
- Date: 2026-12-15
- Author: Amal Karaoud

## Context

RuleGate v0.2 gated a rule on its absolute recall over 3 scenarios (PASS if the point estimate
reached 85 %). The technical audit of commit 543afb4 showed two consequences: a trivial rule
matching every access to LSASS passed with 3/3, and a rule change that broke a filter was not
noticed, because absolute recall on a handful of scenarios says almost nothing.

The question a reviewer asks about a pull request is relative: does this change lose something
that worked, or add noise that was not there?

## Decision

`compare` and `ci` run the baseline and the candidate on the same data and gate on the
differences: scenarios lost or gained, new alerts on labelled `must_not_alert` events, new alerts
on benign data. Absolute recall and false-positive rates are computed for the candidate and
reported as context. `evaluate` keeps the absolute checks for a rule judged alone.

## Consequences

- A change can be judged with little data: one lost scenario is a FAIL whatever the sample size.
- A PASS means "no regression measured on these data", which the reports and README state.
- A new rule has no baseline; its regression check is INCONCLUSIVE and the absolute checks apply.
