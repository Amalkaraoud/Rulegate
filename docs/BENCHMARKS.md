# Benchmarks (v0.3)

Measured on 2026-12-15 on a Linux container with 4 vCPU (Intel Xeon, 2.3 GHz) and 15 GB of RAM,
Python 3.13, warm file cache. Time is wall-clock; memory is the peak resident set size of the
RuleGate process. These are single runs, so treat differences under about 10 % as noise.

| Operation | Time | Peak memory | Exit |
|---|---:|---:|---:|
| `rulegate demo` (5 synthetic cases) | 0.5 s | 44 MB | 0 |
| `rulegate validate` (1 rule) | 0.4 s | 38 MB | 0 |
| `rulegate datasets verify --attack-only` (22 files) | 0.3 s | 40 MB | 0 |
| `rulegate evaluate --dev` (6 scenarios, 236 benign events) | 0.8 s | 61 MB | 1 (benign rate FAIL) |
| `rulegate evaluate` (22 scenarios, 7,401 benign test events) | 15.5 s | 1.6 GB | 1 (benign rate FAIL) |
| `rulegate compare` baseline vs candidate, full data | 15.1 s | 1.6 GB | 0 |
| `rulegate datasets prepare` (7 benign archives, 621 MB) | 129 s | 33 MB | 0 |
| Test suite (`pytest`, 312 tests, without coverage) | about 36 s | | 0 |
| Mutation check (19 mutants) | about 20 s | | 0 |

Where the time goes: in `evaluate` and `compare`, loading the seven OTRF compound campaigns
(22,000 to 32,000 in-scope events each, after the Sysmon channel filter) into SQLite dominates;
rule conversion and queries take milliseconds. `prepare` streams each EVTX file and keeps only
EID 10 events to LSASS, which is why its memory stays low.

Reproduce with any wall-clock timer, for example on Linux:

```bash
/usr/bin/time -v rulegate compare --candidate rules/rulegate/lsass_suspicious_access.yml --baseline-ref HEAD
```
