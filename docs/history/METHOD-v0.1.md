> **Version note.** This is the v0.1/v0.2 recall method (point estimate on 3 scenarios). It is
> superseded by [METHODOLOGY.md](../METHODOLOGY.md) and kept for the record.

# RuleGate measurement method (v0.1)

RuleGate answers one question per rule: *on pinned, public attack recordings, does this
Sigma rule fire on the event that actually represents the attack?* It is a defensive
regression gate for detection content, not a benchmark of products.

## Unit of measurement: the scenario

A **scenario** is one pinned dataset file (here, one OTRF Security-Datasets zip) plus a
list of **expected events**, each described by field criteria in
`datasets/attack/manifest.yaml`:

```yaml
expected:
  - EventID: 10
    Channel: Microsoft-Windows-Sysmon/Operational
    SourceImage|endswith: '\powershell.exe'
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess: '0x1010'
```

Criteria use Sigma-style modifiers (`endswith`, `startswith`, `contains`, plain equality)
and compare case-insensitively. Expected events are never identified by line number or
position, so re-exported or re-ordered data stays valid.

A rule **detects** a scenario when at least one of its alerts matches every criterion of
one expected entry. Alerts on other events of the same attack file are counted and shown
(`unexpected_alerts` in the JSON report), but they are **not** true positives: an attack
file also contains ordinary background activity.

## Recall

```
recall = scenarios detected / applicable scenarios
```

A scenario is applicable to a rule when the rule carries the scenario's ATT&CK tag
(`attack.t1003.001`). Reports always show the fraction next to the percentage, e.g.
`2/3 (66.7%)`, because with n = 3 a single scenario moves recall by 33 points.

## Source types are never mixed

Every dataset declares a `source_type`:

| Source type | Meaning | Used for |
|---|---|---|
| `public_attack` | Public recordings of real attack tooling | Recall, and the gate |
| `benign_lab` | Normal activity without attacks | FP rate |
| `synthetic` | Hand-written events | Unit tests only |

Reports have one section per source type. The synthetic fixtures under `tests/fixtures/`
check engine behaviour and never appear in measurements.

## Thresholds (`rulegate.yaml`)

| Key | Value | Meaning |
|---|---|---|
| `recall_min` | 0.85 | Gating rules must reach this recall on `public_attack` |
| `fp_per_10k_max` | 2 | Maximum alerts per 10,000 benign events |
| `min_benign_events` | 15000 | Smallest benign corpus that can support an FP verdict |

### Why 15,000 benign events

With 0 alerts on N events, the 95% upper confidence bound on the per-event FP rate is
about 3/N (the **rule of three**). Per 10,000 events that is 30,000/N. The bound equals the
2-per-10k threshold at N = 15,000. Below that size, even a perfect zero-alert run cannot
show that the rule meets the threshold, so the status is `INCONCLUSIVE`, never `PASS`.

v0.1 has no benign corpus yet, so every rule reports
`INCONCLUSIVE (no benign corpus)`.

## Gate and exit code

`python -m rulegate evaluate` exits with **1** if any rule in `rules/rulegate/` fails recall
on `public_attack`, fails to convert or run, or has no applicable public scenario (the gate
fails closed). Since v0.2 it also exits with 1 when a gating rule has FP **FAIL** on a valid
benign test corpus; FP INCONCLUSIVE does not block. Otherwise it exits with 0. Rules in
`rules/sigmahq/` are shown as a reference and never affect the exit code. The benign corpus,
the common FP denominator and the verdict are defined in
[BENIGN_PROTOCOL.md](../BENIGN_PROTOCOL.md).

These commands support that protocol without changing the gate:

- `python -m rulegate lab-check` compares the lab host records written by `lab/check-host.ps1`
  before the pilot (at least 4 hosts, 2 per split, distinct names, one Sysmon binary and the
  same active rules everywhere) and writes the pilot manifest with the split fixed.
- `python -m rulegate export` turns the event XML collected on each host (`lab/collect.ps1`)
  into pseudonymised JSON lines; it never replaces an existing file without `--force`.

- `python -m rulegate test-run` is the single evaluation on the sealed test part. It returns
  the same exit code as `evaluate`, and records the run in an append-only, hash-chained log:
  rule commit and hashes, corpus and configuration fingerprints, eligible events and per-rule
  results. A run that fails or is killed is recorded as aborted or interrupted and never counts
  as a verdict. A corpus with a final verdict cannot be evaluated again.
- `python -m rulegate ablate --manifest <dev manifest>` measures rule variants (per value,
  leave one out, per filter, top noise) on the dev part only. It refuses any test entry before
  reading a file and never affects an exit code.

## Execution engine

Events (one JSON object per line) are loaded into an in-memory SQLite table, and each rule is
converted by pySigma (`pysigma-backend-sqlite` with `pysigma-pipeline-sysmon`). Five behaviours
guard against silent errors, and each has a dedicated test that a mutation test confirmed:

1. Integer-valued fields (EventID) are stored as `INTEGER`. In an untyped column the text
   `'10'` does not equal `10`, so recall would drop to 0 without any error.
2. Fields a rule references but the data lacks (e.g. `SourceUser`) are added as all-NULL
   columns instead of crashing the query.
3. Field names that differ only by case (`ProcessId` / `ProcessID`, which occur in the OTRF
   data) are merged into one column.
4. A `Channel = Microsoft-Windows-Sysmon/Operational` condition is added, because the Sysmon
   pipeline only constrains EventID, and EventID 10 exists in other channels.
5. Text columns use `COLLATE NOCASE`. Sigma matching is case-insensitive, but SQLite's `=`
   is not, so `0x1FFFFF` would otherwise miss a rule written as `0x1fffff`.

Datasets are downloaded from a pinned commit, checked against their SHA-256 and never
committed. A mismatch aborts with an error naming the expected and actual digests.

## Limitations

- **Small n.** Three scenarios for one technique and one telemetry source (Sysmon EID 10).
  The recall figures are indicative, not statistically strong.
- **Lab recordings.** OTRF data was recorded in lab environments, and some scenarios hold a
  single expected event. Real environments differ in tooling, Sysmon configuration and noise.
- **No benign corpus.** FP behaviour is unmeasured. Note that the gating rule matches
  `0x1010`/`0x1410` without exclusions; SigmaHQ marks these masks as noisy, so an FP
  measurement is needed before any production use. The v0.2 benign corpus and FP verdict are
  specified in [BENIGN_PROTOCOL.md](../BENIGN_PROTOCOL.md). The tooling and the lab scripts
  (`lab/`) are ready, but the lab pilot and collection have not been run, so every rule still
  reports `INCONCLUSIVE (no benign corpus)`.
- **Expected events are author-defined.** The criteria reflect our reading of each dataset.
  A wrong criterion would bias recall, which is why they are kept short and reviewable.
- **Backend semantics.** Results depend on the pinned pySigma versions and their SQL
  translation. A version bump should be re-validated with the test suite.
