# Protecting `main` and requiring the checks

Author: Amal Karaoud. This page explains how to make RuleGate and the software-quality CI
actually block a merge, and how to apply that protection with `tools/branch_protection.py`.
Nothing here changes a repository until you run the script with `--apply`.

## 1. A red check is not a blocked merge

| Situation | Can the pull request merge? |
|---|---|
| A workflow fails, the branch is not protected | **Yes.** The red cross is only a signal. |
| A workflow fails, its check is not in the required list | **Yes.** Same as above. |
| A required check fails | **No.** |
| A required check never reports (skipped by a `paths:` filter, renamed job, matrix changed) | **No, forever.** GitHub shows "Expected — Waiting for status to be reported". |
| A required check passed on an old base, `strict` policy on | **No** until the branch is updated and the check runs again. |

So a gate needs both the workflow and a rule that names its check. The second row is the usual
mistake. The fourth row is the second most common one: a required check must run on every pull
request. That is why the example workflow for detection repositories has no `paths:` filter.
`rulegate ci` exits 0 with "nothing to gate" when no gated rule changed.

## 2. What the script sets

One repository ruleset named `rulegate-protect-default-branch`, on the default branch,
enforcement `active`, with no bypass (administrators included):

| Rule | Effect | Why |
|---|---|---|
| `deletion` | the branch cannot be deleted | history is the evidence |
| `non_fast_forward` | no force push | same |
| `required_signatures` | every commit on the branch must carry a verified signature | your SSH-signed commits; an unsigned commit cannot land |
| `pull_request`, 0 approvals, conversations resolved, merge method **merge** only | every change goes through a pull request | see below |
| `required_status_checks`, strict | the listed GitHub Actions checks must pass on a branch that is up to date with `main` | the merge waits for the CI |

**Why merge commits only.** A merge commit keeps your signed commits on `main` unchanged; GitHub
signs the merge commit it creates itself, and that signature shows as verified. A squash merge
would replace your commits with one commit signed by GitHub's key, so your SSH signatures would
leave the history of `main`. A rebase merge rewrites the commits, so GitHub cannot keep their
signatures. With `required_signatures` on, GitHub refuses a rebase merge.

**Why 0 approvals.** You are the only maintainer, and GitHub never lets the author approve their
own pull request. With 1 required approval, nothing could merge. Raise the number when a second
maintainer joins.

**Required checks.** By default the script reads the names of the successful GitHub Actions
check runs on the head of the default branch. For this repository, on 2026-12-15, these are the
nine CI jobs: `Lint, types, coverage, mutation check`, `Secret scan`,
`Build, install from the wheel, run the demo`, and `Tests (<os>, Python <version>)` for
`ubuntu-24.04` and `windows-2025` with Python 3.11, 3.12 and 3.13. Each check is pinned to the
GitHub Actions app (id 15368), so a status posted by another app under the same name does not
count. If you rename a job or change the matrix, run the script again: a stale name blocks every
pull request (section 1, fourth row).

**The tenth check (0.5): `RuleGate rule gate`.** Version 0.5 adds
`.github/workflows/rulegate.yml`, which runs this repository's own composite action on every pull
request and on every push to `main`. On a pull request that changes no gated rule it reports
"nothing to gate" in seconds (it skips the dataset download, `ci --plan`); on a pull request that
changes `rules/rulegate/` it runs the full gate. The push trigger records the check on the head
of `main`, which is where the script reads the names from. So, once the 0.5 pull request is
merged and the push run is green, a dry run lists ten checks; applying it makes the rule gate a
required check.

## 3. Procedure

Prerequisites: the GitHub CLI signed in with an account that administers the repository
(`gh auth status`), and Python 3.11 or later. The script writes nothing without `--apply`.

1. **Dry run (reads only).**

   ```
   python tools/branch_protection.py
   ```

   It prints the required checks, the differences from the live ruleset, and the exact payload.
   Check that the list holds every CI job and nothing else.

2. **Apply (your decision).**

   ```
   python tools/branch_protection.py --apply --confirm Amalkaraoud/Rulegate
   ```

   `--confirm` must repeat the repository name. The script creates the ruleset, or updates it in
   place, then reads it back and exits 2 if what GitHub stored differs from what it sent.
   Running it again with nothing to change writes nothing.

3. **Check what GitHub enforces.**

   ```
   gh api repos/Amalkaraoud/Rulegate/rules/branches/main
   ```

4. **Test it with a throwaway pull request.** Open a pull request whose only change is a
   comment. The merge button should stay disabled until the nine checks pass. A direct
   `git push origin main` should be refused.

5. **Undo, if needed.** In the repository settings, under Rules, then Rulesets, set the
   ruleset to Disabled or delete it. With the CLI, use
   `gh api --method DELETE repos/Amalkaraoud/Rulegate/rulesets/<id>`, with the id from
   `gh api repos/Amalkaraoud/Rulegate/rulesets`.

The payload alone, without any network call, is printed by
`python tools/branch_protection.py --offline --check "<name>"`.

## 4. For a detection repository that uses RuleGate

Use the same script with `--repo OWNER/REPO` and `--check "Gate changed Sigma rules"` (the job
name in `examples/rulegate-pull-request.yml`), plus that repository's other checks. Keep
`inconclusive_policy: strict`, the default: then only a PASS lets a rule change merge
(METHODOLOGY 2.1). With `warn`, an INCONCLUSIVE rule merges while its reports still say
INCONCLUSIVE. Choose `warn` only as a recorded, temporary decision.

**A pull request runs its own version of the workflow.** With the `pull_request` trigger, GitHub
runs the workflow file of the pull request's merge commit. A pull request can therefore edit
`.github/workflows/rulegate.yml` (pass `--inconclusive-policy warn`, point `--config` elsewhere,
delete the job). Deleting or renaming the job leaves the required check missing, so the merge
stays blocked; editing its options does not. RuleGate cannot see this from inside the job, so the
control is a review of every change to `.github/` and to the gate inputs: a `CODEOWNERS` file
that names the owners of `.github/`, `rulegate.yaml` and `datasets/`, and the ruleset's
`require_code_owner_review` set to true once a second maintainer exists (it asks for a code
owner's approval, and GitHub does not let the author approve their own pull request). Do not switch to
`pull_request_target` to get around this: it runs with write permissions next to untrusted code.

**A change may not rewrite its own gate inputs.** Since 0.4, `rulegate ci` fails a change that
modifies gated rules together with the configuration file or a manifest it names (docs/CLI.md,
`ci`): merge the gate change first, reviewed on its own, then the rules.

## 5. What has and has not been verified

- Verified: the payload and the dry run, by unit tests with a fake GitHub
  (`tests/test_branch_protection.py`), and by one dry run against this repository on 2026-12-15.
- Verified on GitHub on 2026-12-16 (read-only API calls): the ruleset applied by the owner is
  active on `main` (id 29640110) with the nine CI checks required, signed commits required, no
  force push, no deletion and no bypass actor; every pull request since 0.3.1 merged through it.
- Not yet verified: the tenth check. Adding `RuleGate rule gate` to the required list, and the
  demonstration pull request whose regression it blocks, are remote changes that wait for the
  owner's decision ([PR_DEMO.md](PR_DEMO.md), section "On GitHub").
