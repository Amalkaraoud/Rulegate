<p align="center"><img src="assets/branding/rulegate-logo.png" alt="RuleGate" width="320"></p>

# RuleGate

[![CI](https://github.com/Amalkaraoud/Rulegate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Amalkaraoud/Rulegate/actions/workflows/ci.yml)
[![RuleGate](https://github.com/Amalkaraoud/Rulegate/actions/workflows/rulegate.yml/badge.svg?branch=main)](https://github.com/Amalkaraoud/Rulegate/actions/workflows/rulegate.yml)
![Python 3.11 to 3.13](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)

**A pre-merge gate for Sigma detection rules.** RuleGate replays pinned public attack recordings
and benign event corpora against the old and the new version of a rule, and tells a pull
request whether the change loses detections, adds noise, breaks the rule, or cannot be judged
on the data available.

Version 0.5.0 · research prototype by Amal Karaoud · scope: Windows Sysmon process access
(Event ID 10) to LSASS, MITRE ATT&CK T1003.001 · evaluated on public data only.

## The problem

Detection teams keep Sigma rules in Git, and a one-line edit made to silence noise can quietly
stop a rule from detecting credential dumping. Linters check syntax; they do not say which
attacks a change stops detecting, and a "zero alerts on a sample" check cannot tell a quiet rule
from a broken one. Reviewers end up approving rule changes on intuition.

## What RuleGate does

For every changed rule in a pull request, RuleGate:

1. validates it (YAML, log source, **every field name** against the Sysmon schema) and converts it
   with pySigma;
2. runs the baseline and the candidate on the same frozen data in an in-memory SQLite engine;
3. reports the attack scenarios **lost or gained**, new alerts on labelled background activity,
   and new alerts on benign data, with exact statistical bounds;
4. returns one verdict and an exit code that a required GitHub check can enforce.

| Verdict | Exit | Meaning |
|---|---:|---|
| PASS | 0 | Every gating check passed on sufficient evidence |
| FAIL | 1 | Established problem: lost scenario, new alert on labelled background, rule deleted or retired, excessive new noise, silent new rule, or a change that also relaxes its own gate |
| ERROR | 2 | Invalid rule, configuration, data or run (unknown field, broken YAML, altered dataset, Git error). Never a silent PASS |
| INCONCLUSIVE | 3 | The data cannot support a conclusion (bounds straddle the threshold, presumed-benign or synthetic data, too few hosts) |

Under the default `strict` policy only PASS exits 0, so only PASS can merge.

## How it works

```mermaid
flowchart LR
    PR["Pull request<br/>changed Sigma rules"] --> PLAN["rulegate ci --plan<br/>which rules changed?"]
    PLAN -- "no rule changed" --> OK["PASS: nothing to gate<br/>(seconds, no download)"]
    PLAN -- "rules changed" --> FETCH["datasets fetch / prepare<br/>HTTPS, SHA-256 pins, size limits"]
    FETCH --> ENG[("In-memory SQLite<br/>Sysmon EID 10 events<br/>read-only queries")]
    PR --> CONV["Baseline + candidate<br/>field allow-list, pySigma to SQL"]
    CONV --> ENG
    ENG --> GATE{"Differential gate<br/>rule status · lost scenarios<br/>must_not_alert · new benign alerts"}
    ENG --> CTX["Absolute context<br/>Clopper-Pearson recall<br/>Poisson FP bounds"]
    GATE --> V["Verdict + exit code<br/>PASS 0 · FAIL 1 · ERROR 2 · INCONCLUSIVE 3"]
    CTX --> REP["Reports: Markdown, JSON,<br/>HTML, SARIF, CI summary"]
    GATE --> REP
    V --> CHK["Required GitHub check<br/>blocks the merge"]
```

More detail, module by module: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Try it in one minute (offline, synthetic data)

```bash
python3 -m venv .venv && .venv/bin/python -m pip install -e .
.venv/bin/rulegate demo
```

On Windows PowerShell: `py -3 -m venv .venv`, `.\.venv\Scripts\python.exe -m pip install -e .`,
then `.\.venv\Scripts\rulegate.exe demo`. The demo builds nine rule changes on clearly labelled
synthetic data and checks that each reaches its expected verdict:

| Change | Verdict |
|---|---|
| Filter a backup agent, keep every detection | PASS |
| Drop the full-access mask `0x1fffff`: a scenario is lost | FAIL |
| Add mask `0x1001`: 72 new benign alerts, above budget on the lower bound | FAIL |
| Misspell `GrantedAccess` | ERROR |
| Add a mask seen once on one benign host (1 new alert to review) | INCONCLUSIVE |
| Add a mask that Defender uses inside the attack captures | FAIL |
| New rule, quiet everywhere, but synthetic data cannot prove recall | INCONCLUSIVE |
| New rule silent on every applicable scenario | FAIL |
| Same logic, `status: deprecated` (pipelines would skip it) | FAIL |

`python tools/pr_demo.py` goes one step further: a throwaway Git repository with 16 pull-request
branches (including "fail, then fixed on the same branch") gated by `rulegate ci` exactly as in
CI ([docs/PR_DEMO.md](docs/PR_DEMO.md)).

## Results on public data

Measured with the real rule [`rules/rulegate/lsass_suspicious_access.yml`](rules/rulegate/lsass_suspicious_access.yml)
on 22 public attack scenarios (OTRF Security-Datasets, EVTX-ATTACK-SAMPLES,
EVTX-to-MITRE-Attack) and the NextronSystems EVTX baseline, all pinned by SHA-256.

| Question | Result | What it supports |
|---|---|---|
| Did the v0.3 revision of the rule lose anything? (single held-out judgement) | **PASS**: no scenario lost or gained, no new alert on labelled background, 54 benign test alerts removed | The revision is safe relative to the previous rule |
| Does a tempting regression get caught? (0.5: exclude an antivirus service and drop mask `0x1fffff`) | **FAIL**, exit 1: 6,232 of 6,261 benign alerts gone, but 11 attack scenarios lost; restoring the mask gives **PASS** | The gate catches a realistic tuning mistake on real data, in 16 s |
| Absolute held-out recall | 15/16 scenarios in 9 clusters; 95 % cluster bound [0.571, 0.994]: **INCONCLUSIVE** at a 0.85 target | 9 clusters cannot establish 0.85; about 19 would be needed |
| Benign alert rate | 6,261 alerts on 7,401 test events: **FAIL** on presumed-benign data | The public "goodware" corpus is noisy and unvalidated |
| Dev vs test noise reduction (−78.33 % vs −0.86 %) | Explained by the mix of processes, not overfitting | [docs/research/GAP_ANALYSIS.md](docs/research/GAP_ANALYSIS.md) |
| Engine scaling | linear: 1,000,000 events loaded in about 6.5 s, 957 MB | [docs/BENCHMARKS.md](docs/BENCHMARKS.md) |

These numbers do **not** say the rule is production-ready. Full figures, commands and caveats:
[docs/EVALUATION.md](docs/EVALUATION.md).

## Why it is different

Running Sigma on EVTX with SQLite (Zircolite) and per-rule regression tests (SigmaHQ CI, rsigma,
Splunk contentctl) already exist. In the documentation reviewed
([docs/research/TOOL_COMPARISON.md](docs/research/TOOL_COMPARISON.md)), RuleGate adds:

- a **version-to-version decision**: the scenarios a change loses or gains, named;
- **statistical honesty**: exact Clopper-Pearson and Poisson bounds, clustered by host or
  campaign, and an explicit INCONCLUSIVE when the data cannot decide;
- **ground-truth discipline**: labels from dataset documentation, a held-out split committed
  before tuning, `must_not_alert` labels, data categories that never mix;
- **fail-closed CI**: unknown fields, invalid baselines, deleted or retired rules and
  self-relaxed gates are ERROR or FAIL, never PASS.

## Limits

- One behaviour (Sysmon EID 10 to LSASS). Other techniques need their own labelled scenarios.
- No independently validated benign corpus: a false-positive PASS is impossible on today's
  public data, by design ([docs/BENIGN_CORPUS_PROTOCOL.md](docs/BENIGN_CORPUS_PROTOCOL.md)).
- 16 held-out scenarios in 9 clusters cap the recall evidence; the held-out split has been used
  once, with one documented caveat.
- SQLite simulates Sigma semantics, not a given SIEM; no SIEM parity has been measured on a real
  installation ([docs/SIEM_ADAPTERS.md](docs/SIEM_ADAPTERS.md)).
- Single maintainer: the gate's own code and workflow are protected by review and the branch
  ruleset, not by RuleGate itself.

All limits: [docs/LIMITATIONS.md](docs/LIMITATIONS.md). Future work: [docs/ROADMAP.md](docs/ROADMAP.md).

## Use it in CI

This repository gates its own rules with
[.github/workflows/rulegate.yml](.github/workflows/rulegate.yml). A detection repository uses the
composite action pinned to a reviewed commit
([examples/rulegate-pull-request.yml](examples/rulegate-pull-request.yml)):

```yaml
permissions:
  contents: read
jobs:
  gate:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: Amalkaraoud/Rulegate@<reviewed commit SHA>
        with:
          base-ref: origin/${{ github.base_ref }}
```

A red check blocks a merge only when it is a **required status check** on a protected branch.
On pull requests that change no rule the job reports "nothing to gate" in seconds, so requiring
it never blocks ordinary changes. Setup and the GitHub demonstration:
[docs/BRANCH_PROTECTION.md](docs/BRANCH_PROTECTION.md), [docs/PR_DEMO.md](docs/PR_DEMO.md),
[docs/CI_CD.md](docs/CI_CD.md).

## Reproduce the real-data results

About 650 MB are downloaded (621 MB of benign archives, removable after conversion); every file is
SHA-256 verified and nothing from a dataset is executed.

```bash
.venv/bin/python -m pip install -e ".[evtx]"
.venv/bin/rulegate datasets fetch
.venv/bin/rulegate datasets prepare --delete-archives
.venv/bin/rulegate compare --candidate rules/rulegate/lsass_suspicious_access.yml --baseline-ref 543afb4
```

Step-by-step instructions for Windows and Linux: [docs/REPRODUCE.md](docs/REPRODUCE.md).

## Quality

Measured on 2026-12-16 for 0.5.0: 477 tests (473 passed and 4 Windows-only skipped on Linux),
`ruff`, `mypy --strict` for Linux, Windows and macOS, 48/48 targeted mutants killed
(`tools/mutation_check.py`), `actionlint` and `zizmor` with no finding, hashed lock files with
`pip-audit`, secret scan, and byte-identical reports with `SOURCE_DATE_EPOCH`. The CI runs on
Ubuntu 24.04 and Windows Server 2025 with Python 3.11 to 3.13 and requires 95 % line and branch
coverage.

## Documentation

| Topic | Document |
|---|---|
| Architecture and modules | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Decision model and statistics | [docs/METHODOLOGY.md](docs/METHODOLOGY.md), [docs/adr/](docs/adr/) |
| Every command, option and exit code | [docs/CLI.md](docs/CLI.md) |
| Results, benchmarks, reproduction | [docs/EVALUATION.md](docs/EVALUATION.md), [docs/BENCHMARKS.md](docs/BENCHMARKS.md), [docs/REPRODUCE.md](docs/REPRODUCE.md) |
| Datasets, provenance, licences | [docs/research/DATASETS.md](docs/research/DATASETS.md) |
| Research notes | [GAP_ANALYSIS](docs/research/GAP_ANALYSIS.md), [SYSMON_EID1_STUDY](docs/research/SYSMON_EID1_STUDY.md), [TOOL_COMPARISON](docs/research/TOOL_COMPARISON.md) |
| Sigma rules and examples | [rules/README.md](rules/README.md) |
| CI/CD, branch protection, PR demo | [docs/CI_CD.md](docs/CI_CD.md), [docs/BRANCH_PROTECTION.md](docs/BRANCH_PROTECTION.md), [docs/PR_DEMO.md](docs/PR_DEMO.md) |
| Benign data protocols | [docs/BENIGN_PROTOCOL.md](docs/BENIGN_PROTOCOL.md), [docs/BENIGN_CORPUS_PROTOCOL.md](docs/BENIGN_CORPUS_PROTOCOL.md), [lab/README.md](lab/README.md) |
| SIEM conversion and parity | [docs/SIEM_ADAPTERS.md](docs/SIEM_ADAPTERS.md) |
| Security | [SECURITY.md](SECURITY.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) |
| Limits and future work | [docs/LIMITATIONS.md](docs/LIMITATIONS.md), [docs/ROADMAP.md](docs/ROADMAP.md) |
| History | [CHANGELOG.md](CHANGELOG.md), [docs/history/](docs/history/) |
| Contributing | [CONTRIBUTING.md](CONTRIBUTING.md) |

## Licence

Copyright 2026 Amal Karaoud. RuleGate's original code is licensed under the
[Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.

The [SigmaHQ reference rules](rules/sigmahq/README.md) remain under the Detection Rule
License 1.1 (DRL 1.1). RuleGate downloads external datasets at runtime and does not
redistribute them. Their terms are listed in [DATASETS.md](docs/research/DATASETS.md).
