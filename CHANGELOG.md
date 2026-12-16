# Changelog

All notable changes are listed here. Dates are in UTC.

## 0.5.0 (unreleased, prepared 2026-12-16)

### Changed

- **More noise is a failure when it is certain.** A change that adds benign alerts now FAILs
  when the lower bound of the new-alert rate (widened by the over-dispersion factor) exceeds the
  false-positive budget, on any benign data. Below that it stays INCONCLUSIVE when the new alerts
  exceed `fp.max_new_alerts`, as in 0.4, where every increase was INCONCLUSIVE. Example from the
  demo: 1 new alert on 799 synthetic events gives a lower bound of 0.64 per 10k
  (INCONCLUSIVE); 72 new alerts give 733.84 (FAIL).
- **Retiring a rule by its status is a regression.** New `rule_status` check: FAIL when the
  candidate's Sigma status becomes `deprecated` or `unsupported` and the baseline's was not. In
  0.4 a pull request could switch a rule off this way and pass.
- `rulegate ci` writes its summary (Markdown, JSON, job summary) also when nothing is gated:
  verdict PASS with `nothing_to_gate: true`, so a required check always has a report.
- The composite action lists the changed rules first (`ci --plan`) and downloads the datasets only
  when a gated rule changed: a pull request without rule changes takes seconds.
- `datasets fetch` and `datasets prepare` skip a benign asset whose prepared file already matches
  its pin, so a CI cache of prepared files is enough.

### Added

- `rulegate ci --plan`: JSON (`rulegate.ci-plan/1`) listing the changed gated rules and
  `needs_data`, read from Git and the rule files only.
- `rulegate validate` accepts folders as well as files.
- `.github/workflows/rulegate.yml`: the rule gate on this repository's own rules, job
  `RuleGate rule gate`, on every pull request and on pushes to `main`, ready to become the tenth
  required check (docs/BRANCH_PROTECTION.md, docs/CI_CD.md).
- `rulegate demo` has nine cases (adds excessive noise and retirement by status);
  `tools/pr_demo.py` has sixteen branches.
- docs/PR_DEMO.md, "On GitHub": a two-commit pull request on real data that the gate blocks
  (FAIL, 11 scenarios lost, 8 of them held-out, although 6,232 of 6,261 benign alerts disappear) and then
  lets through (PASS), rehearsed on a local copy of the repository.
- docs/ARCHITECTURE.md, docs/CI_CD.md, docs/REPRODUCE.md, rules/README.md; threats T16 and T17
  in docs/THREAT_MODEL.md; the cluster-interval assumption stated in METHODOLOGY 4.3; the order
  of the checks in METHODOLOGY 6b.
- Four mutants in `tools/mutation_check.py` (48 in total).

### Fixed

- Rule digests on Windows checkouts: `read_text_limited` normalises CRLF to LF, so a rule read
  from a Git for Windows checkout with `core.autocrlf` has the same text and SHA-256 as at a Git
  revision. Ported from pull request #4, which this release supersedes.
- `tools/mutation_check.py` gives each pytest run a private `--basetemp` inside its isolated
  copy. On Windows a stale `pytest-current` link in the shared temporary folder made the
  baseline runs fail at session end although every test passed (also from pull request #4).

### Documentation

- README rewritten (problem, verdicts, diagram, one-minute demo, results, limits).
  Superseded documents moved to docs/history/: the v0.1 method, the v0.1 report, the v0.2 French
  walkthrough and the audit follow-up. docs/ROADMAP.md is now the list of future work.
  presentation/README.md marks the video and slides as v0.2 material.

## 0.4.0 (2026-12-16, tag v0.4.0)

### Changed

- **New rules are judged on their own evidence by default.** `gate.new_rule` now defaults to
  `absolute`: a rule with no baseline version passes only on its own silence,
  `must_not_alert`, recall and false-positive checks. In 0.3 a new rule was compared with an
  empty baseline, so a rule that alerts on nothing passed. `gate.new_rule: differential` keeps
  the old behaviour. Existing rules keep the differential gate.
- **Decision policy (METHODOLOGY 2.1).** PASS only on sufficient data with every check passing.
  FAIL on silence across every applicable labelled scenario, on a broken mandatory check or on
  a false-positive rate above budget on its lower bound. INCONCLUSIVE on missing,
  unrepresentative or uncertain data. ERROR on an invalid rule, configuration, data or run.
- **A change may not relax its own gate.** `rulegate ci` fails a change that modifies gated rules
  together with the configuration file or an attack or benign manifest inside the repository.
  In 0.3 a pull request that lost a detection and raised `regression.max_lost` in the same
  commit passed with exit 0, and so did one that removed the scenario it no longer detected.
- **Missing evidence is never a PASS.** `must_not_alert` with no labelled background event and
  regression with no applicable scenario are INCONCLUSIVE (0.3: PASS). Recall with no labelled
  public scenario is INCONCLUSIVE (0.3: ERROR).
- **`validated_benign` needs evidence.** A public or JSON-lines manifest that declares
  `validated_benign` must carry a `validation` block (reviewer, date, method, review record and
  its SHA-256); otherwise the run stops with ERROR. In 0.3 one manifest line was enough for a
  false-positive PASS. The lab corpus is unchanged.

### Added

- `silence` check: FAIL when a rule raises no expected alert on any applicable labelled
  scenario; INCONCLUSIVE when no scenario applies, or when the silence is explained only by
  fields absent from the data.
- Scenarios whose expected events are absent from the data, or that lack a field the rule reads,
  are left out of recall whatever the outcome and listed under `not_applicable`. On the public
  data shipped today no figure changes.
- `must_not_alert_events` per scenario and `labelled_events` per check in the JSON report.
- `tools/branch_protection.py` and docs/BRANCH_PROTECTION.md: a repository ruleset for the
  default branch (no deletion, no force push, signed commits, pull request merged with a merge
  commit, required GitHub Actions checks on an up-to-date branch, no bypass). Dry run unless
  `--apply --confirm OWNER/REPO`; the written ruleset is read back and compared.
- The example pull-request workflow has no `paths:` filter: a required check that a filter skips
  keeps a pull request waiting forever.
- `tools/benchmark.py`: engine time and peak memory at 1,000 to 1,000,000 synthetic events, each
  size in its own process, with an exact alert-count check (docs/BENCHMARKS.md: linear, about
  0.9 KB and 7 µs per loaded event, 957 MB at one million events).
- docs/research/GAP_ANALYSIS.md and `tools/benign_breakdown.py`: the dev/test gap of the v0.3
  revision (−78.33 % against −0.86 %) is a difference in the mix of processes, not overfitting:
  the excluded components lose every alert on both splits and nothing else changes.
- `tools/pr_demo.py` and docs/PR_DEMO.md: a local detection repository on synthetic data, one
  branch per scenario (PASS, lost detection, syntax error, new rule, noise under each policy,
  deletion, disabling rename, gate relaxed in the same change), gated by `rulegate ci` with
  Markdown, JSON, HTML, SARIF and summary reports, and a check of every expected verdict.
- docs/BENIGN_CORPUS_PROTOCOL.md: independence, review method, record template, data handling
  and the open dual-use decision for the next benign corpus.
- `tools/siem_parity.py` and docs/SIEM_ADAPTERS.md: verified conversion commands for Splunk,
  Lucene and ES|QL, and a parity test that joins the engine's alerts with a SIEM's exports on
  (Computer, EventRecordID). Measured: if the exclusion list is compared case-sensitively, the
  v0.3 revision brings no reduction (dev 120, test 6,315). No real SIEM has been validated.
- docs/research/SYSMON_EID1_STUDY.md and `tools/event_inventory.py`: an EID 1 gate is postponed.
  The public data gives labelled EID 1 evidence in 5 held-out clusters; recall PASS needs 19.

### Fixed

- `tools/benign_breakdown.py` outside a Git work tree printed a traceback; it now reports the
  error and exits 2.
- `tools/benchmark.py` did not pass `mypy --strict` for Windows (`resource.getrusage` does not
  exist there) and called the Windows memory functions without argument or return types, so a
  64-bit process handle could be truncated. `peak_rss_mb()` now branches explicitly on `sys.platform`: the peak working set
  from `GetProcessMemoryInfo` on Windows, `getrusage` elsewhere. The CI runs mypy for Windows and
  macOS as well as Linux.

## 0.3.1 (2026-12-15, pull request #5, not tagged)

Reliability patch. Each defect below was reproduced on 0.3.0 before being fixed, and has
regression tests and a targeted mutant in `tools/mutation_check.py`.

### Fixed

- **An invalid baseline could give PASS.** `compare` with an invalid baseline (for example a
  misspelt field) and a candidate that alerts on nothing returned PASS, exit 0, in every report
  format; with an alerting candidate it returned INCONCLUSIVE. An invalid baseline is now
  ERROR, exit 2, with a `baseline_validity` check located at the baseline in SARIF. The JSON
  report records `baseline_status` (`valid`, `absent`, `invalid`).
- **A Git read error was taken for a new rule.** Any `git show` failure (unreadable object,
  directory at the path) made the baseline "absent". Only a path missing from the revision is
  a new rule now; every other Git failure is ERROR.
- **Overlapping `condition` items counted an event several times.** A Sigma rule whose
  `condition` is a list runs one query per item; an event matched by two items was counted
  twice in recall, benign alerts, FP rates and bounds (for example benign alerts 6 → 12, FP
  82.4 → 164.8 per 10k), and identical duplicate events were merged in the differential sets.
  Every input event now gets an identity when loaded and results are de-duplicated on it. No
  rule shipped in this repository uses a `condition` list, so published results do not change.
- **Pseudonymisation kept look-alike domains in clear.** System domains were matched by
  substring, so `AUTORITECH\Alice` or `MYAUTHORITYCORP\bob` (fictitious) stayed in clear, in
  account fields and in command lines, and the leak check did not see them. System domains are
  now matched by exact name; `IIS APPPOOL` pool names and Entra ID SIDs (`S-1-12-1-...`) are
  pseudonymised; an independent check by shape refuses an output that still holds a host name,
  an account, an account SID or a profile folder; `export` warns when pseudonymisation changes
  what the SigmaHQ `AUTHORI`/`AUTORI` filter sees.
- **A removed final record allowed a second final verdict.** Dropping the last (`completed`)
  record of the test-run log kept the hash chain valid, so the run read as interrupted and the
  spent corpus could be judged again. A retry now needs the interrupted run committed in Git,
  the same RuleGate version, and a tracked log must extend its committed version.
- **Two concurrent test runs could both give a final verdict** on one corpus. A run now holds
  an exclusive `<log>.lock`.
- **Dev/held-out leakage was not checked.** A file (SHA-256) or cluster in both attack splits,
  or a file or declared host in both benign parts, is now refused.
- **`evaluate`, `test-run` and `ablate` ignored `.yaml` rule files** that the gate read.
- **A gated rule could leave the pull-request gate without a FAIL.** `ci` listed changes only
  inside the gated folder and kept only `.yml`/`.yaml` names, so renaming `x.yml` to
  `x.yml.disabled` gated nothing (exit 0). Moves and renames are now read over the whole
  repository: a gated rule moved out or renamed to a non-rule name counts as deleted (FAIL),
  and a rule moved into the folder is compared with its old version.
- **Deleted rules left no report.** `ci` now writes `ci-summary.md` and `ci-summary.json`
  (every changed rule, deletions included) and adds the table to the GitHub job summary.
  The summary gives the gate's own verdict and names the INCONCLUSIVE policy: a verdict is
  never read back from an exit code, so INCONCLUSIVE stays INCONCLUSIVE under `warn` (exit 0)
  and `fail` (exit 1) instead of showing as PASS or FAIL.
- **A misspelt configuration key was ignored silently** (for example `benign.public_manifest`,
  which measured no false positive). Unknown keys are now an error, exit 2.

### Added

- `gate.new_rule: differential|absolute`: the policy for rules without baseline, documented.
  The default, `differential`, keeps the 0.3.0 behaviour.
- `test-log` shows whether the log is tracked in Git; `test-run` reminds to commit it.

### Changed

- README: CI badge, the software-quality CI and the rule-validation CI are described
  separately, and the claim that the workflow never ran on GitHub is replaced by the verified
  run. LIMITATIONS, CLI, METHODOLOGY and BENIGN_PROTOCOL updated.
- The test factory for lab corpora declares one host per split (the protocol splits by host).
- The event identity column makes loading about 10 % slower and a rule query up to about 7 %
  slower at 100,000 events (docs/BENCHMARKS.md); `compare` on the public data is unchanged
  within noise.

## 0.3.0 (2026-12-15, pull request #3, not tagged)

Follow-up of the technical audit of commit 543afb4 (see docs/history/AUDIT_FOLLOWUP.md).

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

## 0.2.0 (2026-12-14)

Recall on 3 OTRF scenarios with an 85 % point-estimate threshold, benign lab protocol and its
commands, French demonstration video and slides.
