# CI/CD (0.5)

Author: Amal Karaoud. RuleGate has two kinds of continuous integration, and they must not be
confused:

| Workflow | Question it answers | Jobs (check names) |
|---|---|---|
| [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) | Is RuleGate itself correct? | 9: `Lint, types, coverage, mutation check`, `Secret scan`, `Build, install from the wheel, run the demo`, `Tests (<os>, Python <version>)` × 6 |
| [`.github/workflows/rulegate.yml`](../.github/workflows/rulegate.yml) | Does this pull request degrade a detection rule of this repository? | 1: `RuleGate rule gate` |

The second one is the product used on itself. A detection repository that adopts RuleGate needs
only the second kind, through the composite action [`action.yml`](../action.yml).

```mermaid
flowchart LR
    PR[Pull request] --> CI[ci.yml: 9 quality jobs]
    PR --> RG[rulegate.yml: RuleGate rule gate]
    RG --> P{ci --plan: gated rule changed?}
    P -- no --> N[nothing to gate, exit 0, no download]
    P -- yes --> F[cache or fetch pinned data, SHA-256 checked]
    F --> G[ci: compare / gate each changed rule]
    G --> V[exit 0 PASS / 1 FAIL / 2 ERROR / 3 INCONCLUSIVE]
    CI --> R[(Ruleset on main: required checks, signed commits, no force push)]
    V --> R
```

## 1. `ci.yml`: quality of RuleGate

Runs on every pull request and on every push to `main`. Permissions: `contents: read` only;
`persist-credentials: false` on every checkout, so no token stays on disk.

| Job | Steps | Fails when |
|---|---|---|
| Lint, types, coverage, mutation check (Python 3.13) | `ruff check src tests tools`; `mypy` strict for linux, win32 and darwin; `pytest --cov --cov-branch --cov-fail-under=95`; `python tools/mutation_check.py` | a lint error, a type error on any platform, a failing test, combined coverage under 95 %, or a mutant that survives or no longer applies (stale) |
| Secret scan | `detect-secrets-hook --baseline .secrets.baseline` on every tracked file | any finding not in the reviewed baseline |
| Tests × 6 | `pytest -q` on Ubuntu 24.04 and Windows Server 2025 with Python 3.11, 3.12, 3.13 | a failing test on any of them |
| Build, install from the wheel, run the demo (Python 3.11) | build wheel and sdist; install the wheel in a clean virtual environment whose path has a space; `rulegate demo`; a regression must exit 1 | packaging error, a demo case off its expected verdict, or a regression that does not fail |

Dependencies are installed with `pip install --require-hashes` from `requirements/*.txt`; a
package whose hash differs from the lock is refused.

## 2. `rulegate.yml`: the rule gate on this repository

Triggers: every pull request (no `paths:` filter, see section 4), pushes to `main` (the run gates
nothing; it records the check name on the head of `main`), and manual runs.

1. Checkout with `fetch-depth: 0`, because the base revision is needed.
2. `actions/cache` restores `data/cache`, keyed by the hash of `datasets/**/*.yaml` and
   `rulegate.yaml`. Changing a manifest changes the key, so data never comes from a stale cache.
   GitHub saves a cache only when the job succeeds, so a failing gate downloads again next time.
3. The composite action (`uses: ./`) installs RuleGate with hash-checked dependencies, then runs
   `rulegate ci --plan`. The plan reads only Git and the rule files and prints JSON
   (`rulegate.ci-plan/1`) with `needs_data`.
4. Only if `needs_data` is true: `datasets fetch` (each archive checked against its SHA-256 in the
   manifest; prepared assets are skipped) and `datasets prepare --split test --delete-archives`.
5. `rulegate ci` gates every changed rule and writes Markdown, JSON, HTML and SARIF reports and the
   job summary. The step's exit code is the verdict.
6. The reports are uploaded as the `rulegate-reports` artifact, also when the gate fails.

Measured on a local copy of the repository (2026-12-16): the plan takes under a second, a pull
request with no rule change exits 0 with "nothing to gate", and a pull request that drops
`0x1fffff` from the gated rule exits 1 in about 17 s once the data is prepared
([PR_DEMO.md](PR_DEMO.md), "On GitHub"). The GitHub run itself is to be recorded by the owner.

## 3. Using the action in another detection repository

```yaml
name: RuleGate
on:
  pull_request:
permissions:
  contents: read
jobs:
  gate:
    name: RuleGate rule gate
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@<full-sha>
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: actions/cache@<full-sha>
        with:
          path: data/cache
          key: rulegate-data-${{ hashFiles('datasets/**/*.yaml', 'rulegate.yaml') }}
      - uses: Amalkaraoud/Rulegate@<full-commit-sha>
        with:
          base-ref: origin/${{ github.base_ref }}
```

Inputs: `base-ref` (required), `config` (`rulegate.yaml`), `rules-dir` (default `rules.gating`
in the configuration), `inconclusive-policy` (`strict`, `fail` or `warn`), `report-dir`,
`python-version`. Output: `exit-code`.

**Pin the action to a full commit SHA** in another repository. Inside this repository the action
runs from the pull request's own commit, so a pull request that edits the gate's code is judged
by the edited gate. That is acceptable for a single maintainer who reviews every pull request, and it is recorded as threat T17 in [THREAT_MODEL.md](THREAT_MODEL.md).

## 4. Making the checks block a merge

A red check blocks nothing unless the branch rules require it. The procedure and the script are
in [BRANCH_PROTECTION.md](BRANCH_PROTECTION.md). Two points matter for CI design:

- **A required check must run on every pull request.** A `paths:` filter would leave pull
  requests without rule changes waiting forever for a check that never reports. That is why
  `rulegate.yml` has no filter and `ci --plan` makes such pull requests cheap.
- **A renamed job is a new check.** After renaming a job or changing the test matrix, run
  `tools/branch_protection.py` again, or every pull request is blocked by the old name.

State on 2026-12-16: the ruleset on `main` requires the nine `ci.yml` checks, signed commits and
pull requests, with no bypass (verified through the API). The tenth check is added after the 0.5
pull request is merged.

## 5. Security of the pipelines

| Measure | Where |
|---|---|
| Third-party actions pinned to full commit SHAs, tag in a comment | all workflows and `action.yml` |
| Read-only token, credentials not persisted | `permissions: contents: read`, `persist-credentials: false` |
| No `pull_request_target`, no secrets used | all workflows |
| Inputs passed through `env:`, never interpolated into shell code | `action.yml` |
| Hash-locked dependencies | `requirements/*.txt`, `--require-hashes` |
| Static analysis of the workflows | `actionlint` and `zizmor` (run before each release; not a CI job) |
| Downloaded archives checked against pinned SHA-256 and a size limit before use; from a tar archive only the one named regular file is written, under a flat name (no path traversal, no links), with a size limit; zip members are read in memory, never extracted | `datasets.py`, `corpora.py`, `evtxio.extract_member` |

Remaining gaps are listed in [LIMITATIONS.md](LIMITATIONS.md) and [ROADMAP.md](ROADMAP.md)
(CODEOWNERS for the gate's files, a size limit on zip members).
