<p align="center"><img src="assets/branding/rulegate-logo.png" alt="RuleGate" width="320"></p>

# RuleGate

[![CI](https://github.com/Amalkaraoud/Rulegate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Amalkaraoud/Rulegate/actions/workflows/ci.yml)
![Python 3.11 to 3.13](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)

RuleGate decides whether a change to a Sigma detection rule can be merged. It replays pinned,
public attack recordings and benign event corpora against the old and the new version of the
rule, and answers five questions with evidence:

1. Does the change lose detections, and which attack scenarios?
2. Does it add alerts on benign activity, and how many?
3. Is the data sufficient to conclude, or is the honest answer "not known"?
4. Can continuous integration accept the change (exit code)?
5. Can anyone reproduce and audit the decision (pinned inputs, versioned JSON, SARIF)?

Version 0.4.0. Scope today: Windows Sysmon process-access events (EID 10) aimed at LSASS
(MITRE ATT&CK T1003.001). Status: research prototype, evaluated on public data only. The
project CI runs on GitHub (Ubuntu and Windows, Python 3.11 to 3.13); the rule-validation
workflow for pull requests has been simulated locally but not yet run on GitHub.

## Who it is for

- **Detection engineers** who keep Sigma rules in Git and want a pull request to show which
  attack scenarios a change loses or gains before it is merged.
- **SOC leads** who need a recorded, reproducible reason for accepting a rule change, and a
  clear "not enough data" instead of a false green light.
- **Reviewers and auditors** who must recompute a decision from pinned inputs.

RuleGate does not replace a SIEM, a detection lab or threat hunting tools such as Chainsaw or
Zircolite; [docs/research/TOOL_COMPARISON.md](docs/research/TOOL_COMPARISON.md) explains where it
sits among existing tools.

## Architecture

```mermaid
flowchart LR
    PR["Pull request<br/>changed Sigma rule"] --> CI["rulegate ci<br/>git diff base...HEAD"]
    CI --> V["Baseline and candidate<br/>validate fields, convert with pySigma"]
    M["Manifests<br/>URL, SHA-256, split, labels"] --> F["datasets fetch / prepare<br/>HTTPS, size limits, digest check"]
    F --> DB[("In-memory SQLite<br/>Sysmon EID 10 events")]
    V --> DB
    DB --> G{"Differential gate<br/>lost / new scenarios<br/>must_not_alert<br/>new benign alerts"}
    DB --> C["Context<br/>exact recall and FP bounds"]
    G --> R["Reports<br/>MD, JSON, HTML, SARIF, summary"]
    C --> R
    G --> X["Exit code<br/>0 PASS, 1 FAIL, 2 ERROR, 3 INCONCLUSIVE"]
```

## Quick start

Python 3.11 or newer. On Linux or macOS:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[evtx]"
.venv/bin/rulegate demo          # deterministic, offline, synthetic data, about 1 s
.venv/bin/rulegate doctor
```

On Windows PowerShell:

```powershell
py -3 -m venv .venv              # any installed Python 3.11 or newer
.\.venv\Scripts\python.exe -m pip install -e ".[evtx]"
.\.venv\Scripts\rulegate.exe demo
"Exit code: $LASTEXITCODE"
```

`rulegate demo` builds five rule changes on clearly labelled synthetic data and shows each
verdict: a safe tightening (PASS), a lost scenario (FAIL), a misspelt field (ERROR), new alerts
that need review (INCONCLUSIVE) and new alerts on labelled background activity (FAIL). Synthetic
data is never counted as evidence; `evaluate` on it reports recall as ERROR on purpose.

To work on real public data (about 650 MB downloaded, of which 621 MB are benign archives that `prepare --delete-archives` removes once converted; everything is SHA-256 verified and nothing is executed):

```bash
rulegate datasets fetch                       # attack scenarios and benign archives
rulegate datasets prepare --delete-archives   # benign EVTX to JSON lines, dev/test split
rulegate compare --candidate rules/rulegate/lsass_suspicious_access.yml --baseline-ref HEAD
```

## Example: a change that loses a detection

In the demo, the candidate drops the access mask `0x1fffff` to silence noise. The Markdown
report (excerpt, synthetic data) shows which scenario is lost and why the build fails:

```text
Verdict: FAIL (exit code 1, inconclusive policy strict)

| Check                                | Gating | Verdict | Measurement                              |
|--------------------------------------|--------|---------|------------------------------------------|
| Rule validity                        | yes    | PASS    |                                          |
| Regression: scenarios lost or gained | yes    | FAIL    | lost: demo-procdump-full-access          |
| New alerts on labelled background    | yes    | PASS    | 0 (max 0)                                |
| New alerts on benign data            | yes    | PASS    | 0 new, 0 removed                         |
```

The same result is written as JSON (for tools), standalone HTML (for people), SARIF (for code
scanning) and a GitHub step summary.

## GitHub Actions

`rulegate ci --base-ref origin/main` compares every gated rule changed since the base revision,
following renames; deleting a gated rule, moving it out of the folder or renaming it to a non-rule name is a FAIL. The repository ships a composite action
([action.yml](action.yml)); a detection repository uses it like this (full file in
[examples/rulegate-pull-request.yml](examples/rulegate-pull-request.yml)):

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

Every option is in [docs/CLI.md](docs/CLI.md).

Two different kinds of CI are involved, and only the second one judges rules:

| | Software-quality CI | Rule-validation CI |
|---|---|---|
| File | [.github/workflows/ci.yml](.github/workflows/ci.yml) in this repository | [examples/rulegate-pull-request.yml](examples/rulegate-pull-request.yml), copied into a detection repository |
| Question | Is RuleGate itself correct? | Can this rule change be merged? |
| Runs | `ruff`, `mypy --strict`, tests on Ubuntu and Windows (Python 3.11 to 3.13), 95 % coverage gate, mutation check, secret scan, package build | `rulegate ci --base-ref origin/<base>` on the changed Sigma rules |
| Status | green on GitHub ([badge](https://github.com/Amalkaraoud/Rulegate/actions/workflows/ci.yml)) | simulated locally; no demonstration pull request on GitHub yet |

A red RuleGate check blocks a merge only when the target branch is protected and the check is
listed as a required status check (repository settings, branch protection or rulesets);
otherwise it is only a signal. [docs/BRANCH_PROTECTION.md](docs/BRANCH_PROTECTION.md) explains
the difference and `tools/branch_protection.py` applies the protection (dry run unless `--apply`).
[docs/PR_DEMO.md](docs/PR_DEMO.md) runs ten pull-request scenarios locally on synthetic data
(`tools/pr_demo.py`) and shows which ones a required check would block.

## Verdicts and exit codes

| Verdict | Exit | Meaning |
|---|---:|---|
| PASS | 0 | Every gating check passed with sufficient evidence |
| FAIL | 1 | A gating check failed: a scenario is lost, a labelled must-not-alert event now alerts, or new benign alerts exceed the budget |
| ERROR | 2 | The input or the run is invalid: unknown field, broken YAML, missing or altered dataset, Git error. Never a silent PASS |
| INCONCLUSIVE | 3 | The data cannot support a conclusion (bounds straddle the target, too few hosts, presumed benign data) |

`--inconclusive-policy strict|fail|warn` maps INCONCLUSIVE to 3, 1 or 0; the verdict itself is
always reported unchanged. Interrupted runs exit 130.

## How it decides

- **Differential gate first.** The gating question is what changed between the baseline and
  the candidate: scenarios lost or gained, new alerts on labelled background activity, new
  alerts on benign data. Absolute recall and false-positive rates are reported as context with
  exact bounds; they gate only when the data can support them.
- **Exact statistics.** One-sided Clopper-Pearson bounds for recall, counted over independent
  clusters (hosts or campaigns) by default because scenarios from one lab are not independent.
  Exact Poisson bounds for benign alert rates, widened by a quasi-Poisson over-dispersion
  factor across hosts. The 15,000-event rule of thumb is the rule of three (14,979 events to
  bound a zero-alert rate under 2 per 10,000 at 95 %).
- **Data categories never mix.** `labeled_malicious`, `validated_benign`, `presumed_benign`,
  `background`, `ambiguous` and `synthetic` have separate roles. A false-positive PASS needs
  validated benign data from at least 3 hosts with no host above half the events and no data
  quality note; presumed benign data can only give FAIL or INCONCLUSIVE; synthetic data is never
  evidence.
- **No leakage.** Rules are tuned on the dev split. The held-out split was used once for the
  v0.3 rule revision and is recorded as such.

The full rationale is in [docs/METHODOLOGY.md](docs/METHODOLOGY.md); decisions are recorded in
[docs/adr/](docs/adr/).

## Results on public data (measured on 2026-12-15)

| Measurement | Result |
|---|---|
| Public attack scenarios | 22 (6 dev, 16 held-out) from OTRF Security-Datasets, EVTX-ATTACK-SAMPLES and EVTX-to-MITRE-Attack, pinned by SHA-256 |
| Benign corpus | EVTX baseline (Apache-2.0), 7,637 eligible EID 10 events on 7 hosts, `presumed_benign` |
| v0.3 rule revision, dev | recall 6/6 kept; benign dev alerts 120 → 26 of 236 events |
| v0.3 rule revision, single held-out judgement | **PASS**: no scenario lost or gained, no new must-not-alert alert, 0 new and 54 removed benign alerts |
| Absolute held-out recall (context) | 15/16 scenarios in 9 clusters; 95 % cluster bound [0.571, 0.994]: **INCONCLUSIVE** against a 0.85 target |
| Absolute benign rate (context) | 6,261 alerts on 7,401 test events: **FAIL**, and the data is `presumed_benign` |
| SigmaHQ reference rules, union | 12/16 held-out scenarios detected, at the cost of more than 6,000 benign test alerts |

These numbers say the revision is safe relative to the previous rule. They do not say the rule
is good enough for production: the public benign data is noisy and unvalidated, and 16 held-out
scenarios from 9 clusters cannot establish recall at 0.85. Details and the exact commands are in
[docs/EVALUATION.md](docs/EVALUATION.md).

## Quality checks

Run locally on 2026-12-15 for 0.4.0 (see [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for timings):
`pytest` (466 tests; 97.1 % line and 92.3 % branch coverage with the public data downloaded;
the CI gate requires 95 % combined line and branch coverage without it, 95.8 % measured on a copy
without the data or the Git history) on
Python 3.11, 3.12 and 3.13, `ruff`, `mypy --strict`, a mutation check of 44 targeted mutants in
an isolated copy (`tools/mutation_check.py`), `pip-audit` on the hashed lock files, `actionlint`
and `zizmor` on the workflows. Deterministic reports: with `SOURCE_DATE_EPOCH` set and the same
output folder, the demo files are byte-identical across runs and across Python 3.11 and 3.13.

## Documentation

- [docs/CLI.md](docs/CLI.md): every command, option and exit code.
- [docs/METHODOLOGY.md](docs/METHODOLOGY.md): the decision model and its statistics.
- [docs/EVALUATION.md](docs/EVALUATION.md): results on public data, with commands.
- [docs/research/DATASETS.md](docs/research/DATASETS.md): dataset inventory, provenance, licences.
- [docs/research/TOOL_COMPARISON.md](docs/research/TOOL_COMPARISON.md): comparison with existing tools.
- [docs/LIMITATIONS.md](docs/LIMITATIONS.md) and [docs/ROADMAP.md](docs/ROADMAP.md).
- [SECURITY.md](SECURITY.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
- [docs/BENIGN_PROTOCOL.md](docs/BENIGN_PROTOCOL.md) and [lab/README.md](lab/README.md): the
  protocol and lab scripts for collecting validated benign data (not run by this project).
- [docs/BENIGN_CORPUS_PROTOCOL.md](docs/BENIGN_CORPUS_PROTOCOL.md): how an independent benign
  corpus earns `validated_benign` (review record checked by RuleGate, no automatic promotion).
- [docs/SIEM_ADAPTERS.md](docs/SIEM_ADAPTERS.md): converting a rule for Splunk or Elasticsearch
  and measuring whether the SIEM flags the same events (no SIEM validated yet).
- [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).

The French video, slides and [docs/DEMO.md](docs/DEMO.md) in `presentation/` describe the
earlier v0.2 demonstration (3 OTRF scenarios); their numbers are not those of v0.3.

## Licence

Copyright Amal Karaoud. All rights reserved; see [LICENSE](LICENSE). Datasets are not
redistributed: they are downloaded at run time under their own licences (MIT, GPL-3.0, CC0 1.0,
Apache-2.0), listed in [docs/research/DATASETS.md](docs/research/DATASETS.md). SigmaHQ rules
in `rules/sigmahq/` are under the Detection Rule License 1.1.
