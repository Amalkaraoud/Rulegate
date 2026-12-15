# Follow-up of the technical audit of commit 543afb4

Author: Amal Karaoud. This file tracks each point of the audit "Audit technique de RuleGate"
(score 5/10, commit `543afb4`) with its verification, the fix and the proof. Statuses:
FIXED (fix on the branch with a test or a measurement), PARTIAL, OPEN, NOT APPLICABLE.
Updated 2026-12-15.

| # | Audit point | Verification on 543afb4 | Fix | Proof | Status |
|---|---|---|---|---|---|
| 1 | A trivial rule (`TargetImage endswith \lsass.exe`) passes the gate | Reproduced: 3/3 PASS, exit 0, 4/2/27 alerts per file | `must_not_alert` labels from dataset documentation; benign alerts reported; differential gate | `test_trivial_rule_fails`: on dev data the trivial rule detects 6/6 but alerts on 23 labelled background events, FAIL | FIXED |
| 2 | Circular ground truth (manifest and rule written together) | Confirmed in Git history | Held-out manifests built from OTRF campaign metadata and EVTX-ATTACK-SAMPLES file names, before any rule change | in the reviewed patch series the held-out manifests (patch 0002) preceded the rule revision; the Git history keeps the datasets commit before the rules commit; METHODOLOGY §9 | FIXED, one caveat: WmiPrvSE seen while labelling |
| 3 | n = 3 scenarios, no interval | Confirmed | 22 scenarios (6 dev, 16 held-out, 11 clusters); exact one-sided Clopper-Pearson bounds, cluster unit by default | `tests/test_stats.py` (SciPy reference values), `test_cluster_bound_uses_the_detected_share_of_clusters` | FIXED |
| 4 | No CI | Confirmed (no `.github/`) | Project workflow (quality, Linux and Windows matrix, package), composite action, example PR workflow; pinned SHAs, read-only token | `actionlint` and `zizmor`: no findings; local simulation of a regression PR exits 1; project CI green on GitHub (run 49617535321, commit 36e231b, 2026-12-15) | PARTIAL: rule-validation workflow not yet run on GitHub, main not protected |
| 5 | FP check never run | Confirmed (`benign.manifests: []`) | EVTX reader; EVTX baseline as a `presumed_benign` corpus with dev/test host split; lab protocol kept | EVALUATION §2; `tests/test_corpora.py` | FIXED for measurement; a FP PASS still needs validated data |
| 6 | FP unit not operational; A = 3, N = 15,000 must not PASS | Confirmed: v0.2 returned PASS on the point estimate | Decision on exact bounds with over-dispersion, host count and share, alert groups; v0.2 commands use the same bounds | METHODOLOGY §2.2 and §5; `tests/test_gate.py::test_fp_check_verdicts`, `tests/test_metrics.py` | FIXED |
| 7 | Misleading SigmaHQ comparison | Confirmed: 2 SigmaHQ rules, recall without FP | Thirteen SigmaHQ LSASS `process_access` rules measured on the same data, recall and benign alerts | EVALUATION §3 | FIXED in the evaluation; the two copies in `rules/sigmahq/` remain report-only references |
| 8 | Unknown columns silently accepted | Reproduced: filter on `SourceImagee` silently inoperative, 3/3 PASS | Field allow-list per log source; unknown field = ERROR | `tests/test_fields.py::test_typo_is_an_unknown_field`, demo case `field-name-typo` | FIXED |
| 9 | Noisy rule (`0x1010`, `0x1410` without filter or call trace) | Confirmed: 6,435 alerts on 7,637 presumed-benign events; `wmiprvse.exe 0x1410` inside OTRF campaigns | Rule revised on dev data only, judged once on held-out data | EVALUATION §2: dev benign alerts 120 → 26, held-out compare PASS, 54 benign test alerts removed | PARTIAL: still far above the benign budget |
| 10 | Lab representativeness | Valid concern; the pilot was never run | Host count, host share and data-quality notes block a FP PASS; protocol kept; limits stated | LIMITATIONS | OPEN (needs a real collection on lab VMs) |
| 11a | Hard-coded report title | Confirmed (`evaluate.py`) | v0.3 reports take the title from the rule | `tests/test_gate.py::test_compare_cases_on_synthetic_data` | PARTIAL: the v0.2 lab command keeps its fixed title |
| 11b | `urlopen` without timeout | Confirmed (`datasets.py`) | Timeout, streaming size limit, scheme guard | `tests/test_datasets.py`, `tests/test_manifest_validation.py` | FIXED (no automatic retry: a failed download is ERROR) |
| 11c | Licence | "All Rights Reserved" | Not changed (owner's decision) | | NOT APPLICABLE |
| 11d | Mixed French/English docs | Confirmed | Public docs in English; the v0.2 French demo, video and slides are kept and marked as v0.2 | README, docs/ | FIXED |

## Mechanisms kept (audit §6)

SHA-256 validation of datasets, pySigma conversion, SQLite engine with its five safeguards
(INTEGER EventID, `COLLATE NOCASE`, case-duplicate columns, missing columns as NULL with correct
negation semantics, Sysmon channel condition), Sysmon pipeline, XML to JSONL export with DTD and
entity refusal, HMAC-SHA256 pseudonymisation, pilot sizing, Poisson bounds, per-host concentration,
dev/test split, the 15,000 threshold (now derived, METHODOLOGY §5.2), ablations, the append-only
hash-chained test-run log, and CI exit codes.

Verified during the audit: a negated filter on a field absent from the data still alerts, as Sigma
requires (`NOT COALESCE(field LIKE …, 0)` in the generated SQL). This is correct and kept.
