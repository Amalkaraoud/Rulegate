# RuleGate threat model (v0.5)

Author: Amal Karaoud. Reviewed 2026-12-16 against the code of version 0.5.0.

## 1. What RuleGate protects

| Asset | Why it matters |
|---|---|
| Integrity of the verdict | A wrong PASS lets a detection regression reach production; a wrong FAIL blocks a valid change |
| The CI runner and its token | RuleGate runs on pull requests, which may come from people outside the team |
| The developer's machine | Developers run `datasets fetch` and `compare` locally on recordings of real attack tools |
| Reproducibility | An auditor must be able to recompute the decision from pinned inputs |

## 2. Trust boundaries and inputs

| Input | Source | Trust |
|---|---|---|
| Candidate Sigma rules | pull request | untrusted |
| `rulegate.yaml`, manifests | repository; may be changed by a pull request | untrusted in a PR, trusted on the base branch |
| Downloaded archives, EVTX, JSON | third-party public repositories | untrusted content, integrity pinned |
| Git revisions passed to `--base-ref` and `--baseline-ref` | CI configuration or user | untrusted strings |
| Saved JSON results given to `report` | user | untrusted |
| Reports opened in a browser | produced by RuleGate from the inputs above | must be inert |

## 3. Threats and controls

| # | Threat (STRIDE) | Control in the code | Verified by |
|---|---|---|---|
| T1 | Tampered or swapped dataset (Tampering) | Every file pinned by SHA-256 in a manifest; `fetch` and `verify` recompute it; a mismatch is ERROR (exit 2), never a skipped scenario | `tests/test_datasets.py`, `tests/test_cli.py` (tampered cache) |
| T2 | Download abuse: huge file, slow server, plain HTTP (Denial of service, Tampering) | Only `https://` or `file://` in manifests and again in the opener; per-file byte limit enforced while streaming, also without `Content-Length`; timeout | `tests/test_manifest_validation.py`, `tests/test_datasets.py` |
| T3 | Hostile archive writes outside the cache (Elevation) | From tar archives, only the single named regular file is extracted, under a flat name, after size and disk checks; zip members are parsed in memory, never extracted | `tests/test_evtxio.py`, `tests/test_corpora.py` |
| T4 | Execution of dataset content (Elevation) | No code path executes, imports or opens dataset content with another program; events are parsed as data | code review; `SECURITY.md` |
| T5 | SQL injection through event field names or rule values (Tampering) | Identifiers quoted with doubled quotes; values bound as parameters; rule SQL produced by pySigma from parsed YAML and run under a read-only SQLite authorizer (only `SELECT`, reads of the events table and functions; writes, `ATTACH`, `PRAGMA` and other tables are refused) | `tests/test_engine.py`, `tests/test_safeio.py` |
| T6 | Option injection into `git` through a revision (Elevation) | A revision that is empty or starts with `-` is refused before any `git` call; arguments passed as a list, never through a shell; `--` ends the options of `git diff` | `tests/test_cli.py` (`--base-ref=--output=...`, `--baseline-ref=-p`) |
| T7 | A misspelt or unknown field makes a rule silently match nothing, so the change passes (Repudiation of the decision) | Unknown field is ERROR; columns missing from the data are added as NULL only for known fields | `tests/test_fields.py`, demo case `field-name-typo` |
| T8 | Hostile rule title or path runs script in the HTML report (Information disclosure) | HTML escaping of every value; single file with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`; no external resource | `tests/test_render.py` |
| T9 | A pull request edits the thresholds or manifests to get a PASS (Tampering) | `rulegate ci` FAILs a change that modifies gated rules together with the configuration or a manifest it names (0.4); a gate-input change alone is listed for review; reports print the configuration SHA-256 | `tests/test_cli.py`, PR demo branch `7-fail-relax-own-gate`; CODEOWNERS on `rulegate.yaml` and `datasets/` remains a process control |
| T10 | Workflow token abuse from a pull request (Elevation) | `permissions: contents: read`; `pull_request` trigger, not `pull_request_target`; `persist-credentials: false`; every action pinned to a full commit SHA; values passed through `env`, not inline expressions | `zizmor --offline --pedantic` 1.33.1 and `actionlint` 1.6.25: no findings (that `actionlint` release predates the `ubuntu-24.04` and `windows-2025` runner labels, so that one message is ignored) |
| T11 | Dependency compromise (Tampering) | Hashed lock files (`uv.lock`, `requirements/*.txt`) installed with `--require-hashes`; `pip-audit` | `pip-audit`: no known vulnerability on 2026-12-15 |
| T12 | Errors hidden as PASS (Repudiation) | Every exception in a measuring command maps to ERROR; worst result wins across rules; Ctrl+C exits 130 | `tests/test_cli.py`, `tests/test_verdict.py` |
| T13 | Personal data leaks from lab exports (Information disclosure) | `export` pseudonymises host and user names with a keyed HMAC; the key stays outside Git; `data/` is ignored | `tests/test_export.py` |
| T14 | A small YAML rule, manifest or configuration that expands when walked ("billion laughs" aliases), an oversized file, or a non-UTF-8 file (Denial of service) | `rulegate.safeio`: YAML aliases are refused by scanning the event stream before any object is built; files above 1 MiB and invalid UTF-8 are refused with a one-line error; a hostile rule is an ERROR verdict, never a crash or a PASS | `tests/test_safeio.py` |
| T16 | A rule taken out of service without deleting it, by `status: deprecated` or `unsupported`, so deployment pipelines skip it while every regression check passes (Tampering) | `rule_status` check: FAIL when the candidate retires a rule the baseline kept active (0.5) | `tests/test_gate.py`, demo case `retire-by-status`, PR demo branch `6c-fail-retire-by-status` |
| T17 | A pull request edits the gate's own code or workflow (`src/`, `action.yml`, `.github/workflows/rulegate.yml`) so that its own rule change passes (Tampering) | The repository's `RuleGate rule gate` workflow runs the action from the pull request's commit: this catches mistakes, not a maintainer who rewrites the gate. The control is the ruleset (no direct push, signed commits, required checks) and review of every change to `src/`, `action.yml` and `.github/` | process control; a detection repository should pin the action to a reviewed RuleGate commit, as `examples/rulegate-pull-request.yml` does |
| T15 | A credential committed to the repository (Information disclosure) | CI `secrets` job: `detect-secrets` (hash-pinned) checks every tracked file against `.secrets.baseline`, which holds no finding; only exact 40- and 64-character hex strings (Git commit ids and SHA-256 pins) are excluded | CI job `secrets`; negative control with a fake AWS key run locally on 2026-12-15 |

## 4. Residual risks

- **Zip size.** Zip members are decompressed as a stream, never written to disk, but without a decompressed-size limit. The archives are
  pinned by SHA-256, so only a file whose digest a maintainer accepted can reach this code. A
  maintainer reviewing a new manifest must check archive sizes.
- **Redirects.** `urllib` follows HTTP redirects, which can leave HTTPS. Integrity still rests on
  the SHA-256 pin; confidentiality is not at stake because nothing secret is sent.
- **`file://` in a manifest** reads a local file into the cache. The SHA-256 check makes this
  useless unless the attacker already knows the file's digest, and the content is never
  executed, but CI reviewers should reject `file://` in manifests on the base branch.
- **pySigma and the EVTX parser** are third-party parsers of untrusted input. They are pinned and
  audited for known vulnerabilities, not fuzzed by this project.
- **Statistical misuse.** A PASS on the differential gate means "no regression measured on these
  data", not "the rule is good". The reports say which data each check used; see
  [LIMITATIONS.md](LIMITATIONS.md).

## 5. Out of scope

The security of the SIEM where rules are deployed, of the lab machines used to collect benign
data, and of the public dataset hosts themselves.
