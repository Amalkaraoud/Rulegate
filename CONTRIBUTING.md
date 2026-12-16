# Contributing to RuleGate

RuleGate is a personal project by Amal Karaoud, published under an all-rights-reserved licence.
Issues and suggestions are welcome; please ask before preparing a large pull request.

## Development setup

```bash
python3.11 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements/ci.txt
.venv/bin/python -m pip install --no-deps -e .
```

With uv: `uv sync --all-extras`. On Windows, use `.venv\Scripts\python.exe`.

## Checks to run before a pull request

```bash
ruff check src tests tools
mypy
mypy --platform win32 && mypy --platform darwin   # code that differs by OS
pytest --cov=rulegate --cov-branch --cov-fail-under=95
python tools/mutation_check.py      # a few minutes; every mutant must be killed
python tools/pr_demo.py --out /tmp/rulegate-pr-demo   # 16 gated pull-request branches
rulegate demo --out /tmp/rulegate-demo
```

Secret scan (the CI `secrets` job runs the same check):

```bash
python -m pip install --require-hashes -r requirements/ci.txt -r requirements/secrets.txt
git ls-files -z | xargs -0 detect-secrets-hook --baseline .secrets.baseline
```

A finding that is not a secret is never silenced by editing the baseline by hand: regenerate it
with `detect-secrets scan --exclude-secrets '^([a-fA-F0-9]{40}|[a-fA-F0-9]{64})$'` and explain
the change in the pull request.

Tests that need the downloaded datasets skip when the cache is empty; run
`rulegate datasets fetch --attack-only` to enable them.

## Rules for changes

- **Data.** Never commit downloaded datasets (`data/` is ignored). A new dataset needs a manifest
  with URL, licence, SHA-256, size, split, category and the source of its ground truth, and an
  entry in `docs/research/DATASETS.md`. Never execute anything from a dataset.
- **Splits.** Tune rules with `--dev` only. Using held-out data is a recorded, one-time event
  (see METHODOLOGY §9).
- **Thresholds.** Do not change a threshold to make a check pass. A threshold change needs a
  written reason in an ADR.
- **Synthetic data** is for tests and the demo only and must be labelled as such.
- **Verdicts.** Any new failure path must produce ERROR, never PASS. Add a test for it.
- **Dependencies.** Update `pyproject.toml`, then regenerate `uv.lock` and the hashed files in
  `requirements/`. Run `pip-audit`.
- **Workflows.** Pin actions to a full commit SHA, keep `permissions` minimal, and run
  `actionlint` and `zizmor --offline --pedantic` on `.github/workflows/`, `action.yml` and
  `examples/`.

## Commits

Use Conventional Commits (`fix(gate): ...`, `feat(cli): ...`, `docs: ...`) with short imperative
subjects in English, one logical change per commit. Commits on the main branch are SSH-signed;
the branch ruleset refuses unsigned commits, force pushes and direct pushes
(docs/BRANCH_PROTECTION.md). A change to `src/`, `action.yml` or `.github/` changes the gate
itself: review it on its own, never together with a rule change (docs/THREAT_MODEL.md, T17).
