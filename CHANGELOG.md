# Changelog

All notable changes are listed here. Dates are in UTC.

## 0.3.0 (2026-12-15)

Follow-up of the technical audit of commit 543afb4 (see docs/AUDIT_FOLLOWUP.md).

### Added

- Differential gate: `rulegate compare` (baseline file or `--baseline-ref` Git revision) and
  `rulegate ci --base-ref` for every gated rule changed in a pull request, renames and deletions
  included.
- Four verdicts with exit codes PASS 0, FAIL 1, ERROR 2, INCONCLUSIVE 3, a configurable
  `--inconclusive-policy strict|fail|warn`, and exit 130 on interruption.
- Exact one-sided Clopper-Pearson recall bounds counted over independent clusters; exact Poisson
  benign-rate bounds with quasi-Poisson over-dispersion; host-count and host-share requirements.
- Data categories (`labeled_malicious`, `validated_benign`, `presumed_benign`, `background`,
  `ambiguous`, `synthetic`) enforced by the gate; `must_not_alert` and `ambiguous` labels.
- 22 public attack scenarios (6 dev, 16 held-out) from OTRF Security-Datasets,
  EVTX-ATTACK-SAMPLES and EVTX-to-MITRE-Attack, and the EVTX baseline benign corpus, all pinned by
  SHA-256 and downloaded at run time; `rulegate datasets list|size|fetch|verify|prepare`.
- Field validation against the Sysmon schema: an unknown field is ERROR instead of a silently
  inoperative rule. `rulegate validate`.
- Reports in Markdown, versioned JSON, standalone HTML (white background, no external resource,
  CSP), SARIF 2.1.0 and a GitHub step summary; `rulegate report` re-renders a saved result.
  `SOURCE_DATE_EPOCH` makes reports reproducible. Reports record the engine package versions
  and, outside reproducible runs, the duration.
- `rulegate demo`: five deterministic cases on labelled synthetic data, one per verdict.
- `rulegate doctor`.
- Composite GitHub Action (`action.yml`), example pull-request workflow and a project CI workflow
  with pinned action SHAs and read-only permissions.
- Hashed lock files (`uv.lock`, `requirements/ci.txt`, `requirements/runtime.txt`), `ruff`,
  strict `mypy`, branch coverage gate, property tests and `tools/mutation_check.py`.
- Documentation in English: CLI reference, methodology, evaluation, datasets, tool comparison,
  threat model, security policy, ADRs, limitations, roadmap, benchmarks.
- Safe reading of untrusted inputs (ported from the v0.2 validator work): YAML aliases are refused
  in rules, manifests and configuration files, files above 1 MiB and non-UTF-8 files are refused
  with a clear message, and converted rule queries run under a read-only SQLite authorizer.
- CI `secrets` job: hash-pinned `detect-secrets` against an empty `.secrets.baseline`.

### Changed

- The gated LSASS rule excludes a short list of Windows components unless the call trace shows
  a dumping library; benign dev alerts 120 → 26 of 236, recall unchanged. Judged once on the
  held-out data: PASS.
- v0.2 commands (`evaluate` on the lab protocol, `test-run`, `ablate`) use bounds-based statuses
  and the worst-result exit code (audit point 6).
- Sigma matching in SQLite is case-insensitive and `EventID` is compared as an integer.
- A benign corpus with data-quality notes (corrupt records, duplicates, lab validity problems)
  can no longer support a false-positive PASS.

### Fixed

- A rule with a misspelt field no longer passes as "silent".
- Downloads stop at the size limit even without `Content-Length`, and only `https://` and
  `file://` are opened.
- A Git revision starting with `-` is refused before `git` runs.
- Windows: `--baseline-ref` and `ci` work in a repository whose path has non-ASCII characters
  (Git output is decoded as UTF-8, not with the locale code page), and a rule checked out with
  CRLF line endings has the same text and digest as on Linux.

## 0.2.0 (2026-12-14)

Recall on 3 OTRF scenarios with an 85 % point-estimate threshold, benign lab protocol and its
commands, French demonstration video and slides.
