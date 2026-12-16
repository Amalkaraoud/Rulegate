# Benchmarks (v0.3, updated for 0.4 and 0.5)

Measured on 2026-12-15 on a Linux container with 4 vCPU (Intel Xeon, 2.3 GHz) and 15 GB of RAM,
Python 3.13, warm file cache. Time is wall-clock; memory is the peak resident set size of the
RuleGate process. These are single runs, so treat differences under about 10 % as noise.

| Operation | Time | Peak memory | Exit |
|---|---:|---:|---:|
| `rulegate demo` (9 synthetic cases, 0.5) | 0.8 s | 43 MB | 0 |
| `rulegate validate rules/rulegate rules/sigmahq` (3 rules, 0.5) | 0.3 s | 38 MB | 0 |
| `rulegate datasets verify --attack-only` (22 files) | 0.3 s | 40 MB | 0 |
| `rulegate evaluate --dev` (6 scenarios, 236 benign events) | 0.8 s | 61 MB | 1 (benign rate FAIL) |
| `rulegate evaluate` (22 scenarios, 7,401 benign test events) | 15.5 s | 1.6 GB | 1 (benign rate FAIL) |
| `rulegate compare` baseline vs candidate, full data | 15.1 s (15.7 s in 0.5) | 1.6 GB | 0 |
| `rulegate ci` with one changed rule, attack data and benign test split (0.5) | 16.6 s | | 1 (regression) |
| `rulegate ci --plan` or `ci` with no gated rule changed (0.5) | under 1 s, no data read | | 0 |
| `rulegate datasets prepare` (7 benign archives, 621 MB) | 129 s | 33 MB | 0 |
| Test suite (`pytest`, 477 tests in 0.5.0, without coverage) | about 65 s | | 0 |
| Test suite with coverage (0.5.0) | about 170 s | | 0 |
| Mutation check (48 mutants in 0.5.0, 44 in 0.4.0) | 204 s (about 140 s in 0.4.0) | 103 MB | 0 |

Where the time goes: in `evaluate` and `compare`, loading the seven OTRF compound campaigns
(22,000 to 32,000 in-scope events each, after the Sysmon channel filter) into SQLite dominates;
rule conversion and queries take milliseconds. `prepare` streams each EVTX file and keeps only
EID 10 events to LSASS, which is why its memory stays low.

## Engine scaling, 1,000 to 1,000,000 events (0.4)

`tools/benchmark.py` measures the engine alone (`load_events`, `convert_rule`, `run_rule` with
`rules/rulegate/lsass_suspicious_access.yml`) on synthetic EID 10 events, each size in a fresh
process so that its peak memory is its own. Ten percent of the events match the rule, and the
tool checks that the number of alerts is exactly one tenth of the events at every size.
Measured on 2026-12-15 on the machine above, Python 3.13, two runs (range shown when they differ),
query time is the median of five runs:

| Events | Alerts | Load | Convert | Query | Peak memory |
|---:|---:|---:|---:|---:|---:|
| 1,000 | 100 | 0.01 s | 8 ms | 1 ms | 36 MB |
| 15,000 | 1,500 | 0.09 s | 7 to 9 ms | 8 ms | 49 MB |
| 100,000 | 10,000 | 0.61 to 0.80 s | 8 ms | 58 to 67 ms | 127 to 128 MB |
| 1,000,000 | 100,000 | 6.3 to 6.5 s | 8 ms | 0.59 to 0.63 s | 957 MB |

What this shows:

- **Time grows linearly.** Loading costs about 6.5 µs per event and a query about 0.6 µs per
  event; converting the rule does not depend on the data.
- **Memory grows linearly too, about 0.9 KB per loaded event** above a base of about 35 MB.
  `load_events` keeps every event as a Python dictionary until the SQLite table is built, and
  the table lives in memory. One million events fit on a 16 GB machine; ten million would need
  about 9 GB by extrapolation (not measured), which a CI runner does not have.
- **The count is exact at every size**: no event is lost or counted twice at scale.

Not covered: reading EVTX or JSON files, the statistics, and the reports. The 1.6 GB of a full
`evaluate` on the public data is larger than this engine cost for the same number of in-scope
events; it is not explained by this benchmark and has not been profiled. A size limit on loaded
events (audit item 1.4i) is still open: the measured slope lets one be set from the memory
available: about one million events per GB.

```
python tools/benchmark.py --sizes 1000,15000,100000,1000000 --out bench
```

## Event identity (0.3.1)

0.3.1 gives every loaded event a row identity and counts each event once per rule, even when a
Sigma condition list produces several overlapping queries. Measured on 2026-12-15 on the same
machine, median of five `run_rule` calls on synthetic EID 10 events (one rule, 10 % matching),
two repetitions each:

| Events | `run_rule` 0.3.0 | `run_rule` 0.3.1 | Load 0.3.0 | Load 0.3.1 |
|---:|---:|---:|---:|---:|
| 1,000 | 7.9 to 8.9 ms | 7.5 ms | 4.2 to 4.7 ms | 4.5 to 4.6 ms |
| 15,000 | 16.8 to 17.8 ms | 17.1 to 17.4 ms | 60 to 63 ms | 65 to 67 ms |
| 100,000 | 70 ms | 75 ms | 400 to 413 ms | 445 to 464 ms |

The extra column costs about 10 % when loading and up to about 7 % per rule at 100,000
events. On the public data, `compare` took 11.9 s with 0.3.0 and 11.3 s with 0.3.1 in one run
each, which is within noise.

Reproduce with any wall-clock timer, for example on Linux:

```bash
/usr/bin/time -v rulegate compare --candidate rules/rulegate/lsass_suspicious_access.yml --baseline-ref HEAD
```
