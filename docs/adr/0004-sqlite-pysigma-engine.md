# ADR 0004: Evaluate rules with pySigma and in-memory SQLite

- Status: accepted
- Date: 2026-12-15
- Author: Amal Karaoud

## Context

RuleGate must run a Sigma rule exactly as written, offline, on a laptop or a CI runner, without
a SIEM.

## Decision

Rules are converted with pySigma 2.4.0, the Sysmon pipeline 3.0.0 and the SQLite backend 2.3.0,
then run against events loaded into an in-memory SQLite table. Safeguards added around the
backend: `EventID` stored as INTEGER, text columns `COLLATE NOCASE` (Sigma matching is
case-insensitive), columns that differ only by case merged, a condition on the Sysmon channel,
known fields absent from the data added as NULL, and unknown fields rejected as ERROR before
conversion.

## Alternatives considered

Chainsaw and Zircolite also run Sigma on EVTX, but they are detection tools: they do not compare
two rule versions, label ground truth or compute bounds. A SIEM backend would test the deployed
query language but needs infrastructure the project does not have.

## Consequences

Results describe the rule's logic on Sysmon fields, not the behaviour of a given SIEM. Backend
quirks are covered by `tests/test_engine.py`. Dependencies are pinned with hashes.
