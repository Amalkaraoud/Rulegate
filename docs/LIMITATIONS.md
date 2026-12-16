# Known limitations (v0.5)

- **One behaviour.** Only Sysmon EID 10 accesses to LSASS (T1003.001) are covered by scenarios,
  labels and field validation. Other techniques need their own scenarios and labels.
- **No validated benign data.** The public benign corpus (EVTX baseline) is `presumed_benign`:
  RuleGate can report its alert counts but never a false-positive PASS on it. It is also
  dominated by a few noisy tools (Process Explorer, an antivirus installer) on 7 hosts. No
  corpus has yet been reviewed under docs/BENIGN_CORPUS_PROTOCOL.md, and RuleGate checks that a
  review record exists and is unchanged, not that the review was done well.
- **Few independent clusters.** 16 held-out scenarios come from 9 clusters. With so few clusters,
  even 9/9 detected gives a 95 % lower bound of 0.717, so a recall PASS at 0.85 is out of reach
  on this data. More clusters, not more scenarios from the same lab, would narrow the bound.
- **The cluster bound is an approximation.** It rescales the detected share to the number of
  clusters (round(C·k/n) out of C) instead of modelling intra-cluster correlation, which 2 to 9
  clusters cannot estimate. It is more conservative than the scenario bound, not exact.
- **Held-out data has been used once.** The v0.3 revision was judged on it; WmiPrvSE accesses
  were seen during labelling. Future revisions judged on the same data are no longer fully
  independent; METHODOLOGY §9 explains how to read later results.
- **Labels are ours.** Ground truth comes from each dataset's documentation, mapped by hand to
  events; a labelling error moves results. Labels are in the manifests for review.
- **No correction for many rules.** Each rule is decided at a one-sided 95 % level. When many
  rules are evaluated at once, some INCONCLUSIVE or FAIL results will happen by chance; the
  report counts the rules evaluated, but no multiple-comparison correction is applied.
- **Sigma subset.** Rules run through the pySigma SQLite backend. Correlation rules, aggregations
  and backend-specific modifiers are not evaluated. Results describe the rule's logic on Sysmon
  fields, not the behaviour of a given SIEM. A SIEM that compares strings case-sensitively can
  lose an exclusion that RuleGate measures (docs/SIEM_ADAPTERS.md section 1); no SIEM parity
  has been measured on a real installation.
- **The rule gate on GitHub depends on the owner's steps.** The project CI (quality, tests on
  Ubuntu 24.04 and Windows Server 2025 with Python 3.11 to 3.13, package, secret scan) is green
  on GitHub and its nine jobs are required checks on `main` (ruleset verified through the API on
  2026-12-16). Version 0.5 adds the `RuleGate rule gate` workflow; making it the tenth required
  check and running the demonstration pull request are remote changes left to the owner
  (docs/PR_DEMO.md). Until they are done, the blocking of a regression on GitHub is documented
  but not observed. The composite action uses bash and POSIX paths: it supports Linux and macOS
  runners, not Windows runners.
- **A red check does not block a merge by itself.** A failing workflow blocks a merge only if
  the branch is protected and the check is a required status check (docs/BRANCH_PROTECTION.md).
- **A pull request runs its own copy of the workflow.** With the `pull_request` trigger, a pull
  request can edit the RuleGate job's options (policy, configuration path). RuleGate cannot detect
  this from inside the job; only a code-owner review of `.github/` and of the gate inputs controls
  it (docs/BRANCH_PROTECTION.md, section 4). RuleGate itself fails a change that edits gated rules
  together with the configuration or a manifest, but not one that edits the workflow.
- **Windows.** The test suite runs on Windows Server 2025 in CI. Tests that call Windows
  PowerShell 5.1 (`lab/`) are skipped on Linux.
- **Zip archives** are decompressed as a stream without a decompressed-size limit; they are pinned by
  SHA-256 (see THREAT_MODEL.md).
- **Memory.** Each scenario's events are loaded into an in-memory SQLite table. A `compare` over
  the full public data takes about 15 s and peaks at about 1.6 GB of memory (measured, see
  BENCHMARKS.md); GitHub-hosted runners have enough, small machines may not. The engine needs
  about 0.9 KB per loaded event (957 MB at one million, measured), and nothing caps the number of
  events loaded. Corpora of several million events would need on-disk tables or streaming queries.
- **New benign alerts on presumed-benign data can FAIL a change.** Since 0.5 an increase whose
  rate alone exceeds the budget on its lower bound is FAIL even on `presumed_benign` data. Some
  of those alerts could be real attacks hidden in the corpus; the report lists them for review.
  A smaller increase stays INCONCLUSIVE.
- **Retirement is judged by Sigma status only.** The `rule_status` check sees `deprecated` and
  `unsupported`. A rule disabled by a SIEM-specific flag outside the Sigma file is invisible to it.
- **New rules need real evidence to pass.** Since 0.4 a rule with no baseline is judged on its
  own absolute checks (`gate.new_rule: absolute`). On the public data shipped today no new rule
  can reach PASS: the benign corpus is `presumed_benign` and the held-out recall needs at least
  19 independent clusters at `recall.min: 0.85`. New rules are therefore INCONCLUSIVE (strict:
  exit 3) until validated benign data and more held-out clusters exist. That is the intended
  outcome, not a defect. `gate.new_rule: differential` restores the 0.3 behaviour, under which a
  silent new rule passes.
- **"Silent" means silent on every applicable scenario.** A rule that misses some labelled
  scenarios is judged by the recall bounds, not by the silence check (METHODOLOGY 2.1).
- **Event identity is per run.** Alerts are de-duplicated by the row number each input event gets
  when loaded, so overlapping `condition` items count an event once. Two identical events in the
  input stay two events; de-duplication of repeated records (same host and `EventRecordID`) is
  a separate step of the benign corpus.
- **Dev/held-out separation is checked from the manifests.** RuleGate refuses a file (SHA-256),
  a cluster or a declared benign host found in both parts, but it cannot detect two different
  files that record the same activity, or a host declared under two names.
- **`ci` measures each changed rule separately**, loading the data again for each one: about
  15 s per rule on the full public data. A pull request that changes many rules takes
  proportionally longer.
