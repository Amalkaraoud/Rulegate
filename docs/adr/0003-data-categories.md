# ADR 0003: Data categories never mix; synthetic data is never evidence

- Status: accepted
- Date: 2026-12-15
- Author: Amal Karaoud

## Context

v0.2 measured false positives on whatever benign data was available and its tests used
hand-written events. A public "goodware" baseline, a lab collection under a protocol, background
noise inside an attack recording and a synthetic fixture do not support the same conclusions.

## Decision

Each data source declares one category: `labeled_malicious`, `validated_benign`,
`presumed_benign`, `background`, `ambiguous`, `synthetic`. The gate enforces what each may
support:

- false-positive PASS only on `validated_benign` data, with at least 3 hosts, no host above half
  the events and no data-quality note;
- `presumed_benign` gives FAIL or INCONCLUSIVE, never PASS;
- `background` events are scored only through explicit `must_not_alert` labels, never as a rate;
- `ambiguous` events are reported, never scored;
- `synthetic` data (JSON lines only) never counts: recall on it is ERROR, a FP check on it never
  passes, and the demo labels every output as synthetic.

Dev and held-out splits are separate manifests; `--dev` never reads held-out data.

## Consequences

The public data available today cannot produce a false-positive PASS. That limitation is stated,
not hidden; the lab protocol in BENIGN_PROTOCOL.md is how a team would obtain validated data.
