# Pull-request demonstration

> SYNTHETIC DATA. The demonstration shows how the gate behaves on rule changes. It is not
> evidence about the quality of any real rule.

`tools/pr_demo.py` builds a throwaway detection repository from the `rulegate demo` data, makes
one branch per scenario, runs `rulegate ci --base-ref main` on each branch exactly as the
pull-request workflow does, writes every report, and checks that each scenario reached its
expected verdict and exit code. Nothing is pushed and nothing leaves the output folder.

```
python tools/pr_demo.py --out rulegate-pr-demo
```

Exit code 0 when every scenario matched, 2 otherwise. The commits use a fictitious identity
(`RuleGate Demo <demo@example.invalid>`) and are not signed, because the repository is synthetic
and local. `--my-git-identity` uses your own Git configuration, signing included.

## Scenarios

"Merge" is what happens when the RuleGate job is a required status check on a protected branch
(docs/BRANCH_PROTECTION.md): only exit code 0 lets the pull request merge.

| Branch | Change | Policy | Verdict | Exit | Merge |
|---|---|---|---|---:|---|
| `pr/1-pass-rename-and-tighten` | rename `lsass.yml` and filter the backup agent | strict | PASS | 0 | allowed |
| `pr/2-fail-lost-detection` | drop the full-access mask: a scenario is no longer detected | strict | FAIL | 1 | blocked |
| `pr/3-error-syntax` | break the YAML of a gated rule | strict | ERROR | 2 | blocked |
| `pr/4-inconclusive-new-rule` | add a rule, judged on its own evidence, which synthetic data cannot give | strict | INCONCLUSIVE | 3 | blocked |
| `pr/5a-noise-strict` | broaden the rule: 2 new alerts on benign data | strict | INCONCLUSIVE | 3 | blocked |
| `pr/5b-noise-fail` | same change | fail | INCONCLUSIVE | 1 | blocked |
| `pr/5c-noise-warn` | same change | warn | INCONCLUSIVE | 0 | allowed |
| `pr/6a-fail-delete-gated-rule` | delete a gated rule | strict | FAIL | 1 | blocked |
| `pr/6b-fail-disable-by-rename` | rename a gated rule to `lsass_copy.yml.disabled` | strict | FAIL | 1 | blocked |
| `pr/7-fail-relax-own-gate` | lose a detection and raise `regression.max_lost` in `rulegate.yaml` | strict | FAIL | 1 | blocked |

Why the noise scenario is INCONCLUSIVE and not FAIL: the two new benign alerts come from
synthetic hosts, which cannot establish a false-positive rate (METHODOLOGY 2.1). The policy
changes only the exit code; the verdict, the reports and the summary stay INCONCLUSIVE. Under
`warn` the pull request merges with an INCONCLUSIVE verdict on record, which is why `strict` is
the default.

Scenario 7 is the reason for the gate-input rule added in 0.4: before it, that branch passed with
exit 0, and so did a branch that removed the missed scenario from the attack manifest.

## Reports

For each branch, `reports/<branch>/` holds:

- `ci-summary.md` and `ci-summary.json`: every changed rule (and every changed gate input) with
  its change, verdict, exit code and report, plus the overall verdict and the policy in force;
- for each compared rule, `compare-<rule>.md`, `.json`, `.html` (standalone, no external
  resource) and `.sarif` (SARIF 2.1.0, for code scanning).

`SUMMARY.md` and `summary.json` at the top of the output folder list every branch. The script
fixes `SOURCE_DATE_EPOCH`, so the generation date printed in the reports is fixed.

## A failing workflow is not a blocked merge

A red RuleGate job only blocks the merge when the branch is protected and the job is a required
status check. Without that, the pull request shows a red cross and can still be merged. The
workflow copied into the demonstration repository (`examples/rulegate-pull-request.yml`) is the
one to use, with three properties that matter:

- **Minimal permissions**: `contents: read` only. Uploading SARIF to code scanning would need
  `security-events: write`; it is left out on purpose and the SARIF files are uploaded as an
  artifact.
- **Pinned actions**: every action is pinned to a full commit SHA with its version in a comment.
  The RuleGate action itself carries a placeholder SHA, so the job cannot run until someone
  replaces it with a commit they have reviewed. A job that cannot resolve its action fails,
  which blocks a required check: the placeholder fails closed.
- **No `paths:` filter**: a required check that a filter skips never reports, and the pull
  request waits forever. `rulegate ci` exits 0 with "nothing to gate" when no rule changed.

The workflow runs on `pull_request`, so a pull request runs its own copy of it and could edit its
options. docs/BRANCH_PROTECTION.md, section 4, explains why only a code-owner review of `.github/`
and of the gate inputs controls that.

## Limits

- The repository is local. Its `rulegate.yaml` names the data folder on the machine that ran the
  script (an absolute path), so it must not be pushed as it is. Publishing the demonstration as
  real pull requests on GitHub needs data paths that do not depend on the machine, the RuleGate
  action pinned to a reviewed commit, and your decision: it is not implemented.
- The scenarios run `rulegate ci` in-process with the same arguments as the workflow. GitHub's
  own behaviour (job status, required check, merge button) is described from GitHub's
  documentation and has not been observed on this repository.
- `tests/test_pr_demo.py` runs the whole demonstration and checks every verdict, exit code and
  report format.
