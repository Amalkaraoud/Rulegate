# ADR 0002: Exact one-sided bounds, counted over independent clusters

- Status: accepted
- Date: 2026-12-15
- Author: Amal Karaoud

## Context

Point estimates on small samples (3/3 = 100 %) were read as proof. Scenarios recorded on one host
or in one campaign share the environment, the tooling and often the same access masks, so they
are not independent trials.

## Decision

- Recall uses the one-sided Clopper-Pearson bound. The verdict is PASS only if the lower bound
  reaches the target, FAIL only if the upper bound is below it, and INCONCLUSIVE otherwise.
- By default the bound is computed over clusters (host or campaign): with C clusters, k detected
  of n scenarios, the effective count is round(C·k/n) out of C. The scenario-level bound is
  reported beside it.
- Benign alert rates use exact Poisson bounds, widened by a quasi-Poisson factor
  φ = max(1, X²/(H−1)) across hosts. The 15,000-event threshold of v0.2 is kept only as the rule of
  three it approximates (14,979 events for a zero-alert upper bound under 2 per 10,000 at 95 %).

## Alternatives considered

Wilson or Jeffreys intervals are narrower but not guaranteed at the stated level for very small
n. Bootstrap resampling needs more clusters than the public data offers. A beta-binomial model
would need an estimate of intra-cluster correlation that 2 to 9 clusters cannot support.

## Consequences

Most absolute verdicts on public data are INCONCLUSIVE, which is the honest result. The
reference values are checked against SciPy in `tests/test_stats.py`.
