# ADR 0005: INCONCLUSIVE fails CI by default (strict policy)

- Status: accepted
- Date: 2026-12-15
- Author: Amal Karaoud

## Context

A gate that turns "not enough data" into success teaches reviewers to ignore it. A gate that
always blocks on missing data cannot be adopted where data is scarce.

## Decision

Four verdicts with distinct exit codes: PASS 0, FAIL 1, ERROR 2, INCONCLUSIVE 3. The default
policy `strict` keeps exit 3, which CI treats as a failure. `fail` maps it to 1; `warn` maps it to
0 for teams that want the report without blocking. The policy changes only the exit code: the
verdict and its reasons are always written unchanged. ERROR is never mapped to success.

## Consequences

Teams choose explicitly, in `rulegate.yaml` or on the command line, to accept uncertainty, and
the choice is printed in every report.
