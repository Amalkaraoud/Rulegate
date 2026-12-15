# Known limitations (v0.3)

- **One behaviour.** Only Sysmon EID 10 accesses to LSASS (T1003.001) are covered by scenarios,
  labels and field validation. Other techniques need their own scenarios and labels.
- **No validated benign data.** The public benign corpus (EVTX baseline) is `presumed_benign`:
  RuleGate can report its alert counts but never a false-positive PASS on it. It is also
  dominated by a few noisy tools (Process Explorer, an antivirus installer) on 7 hosts.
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
  fields, not the behaviour of a given SIEM.
- **The composite action has not gated a real detection repository.** The project workflow
  (`.github/workflows/ci.yml`) runs on GitHub; the composite action (`action.yml`) and the example
  pull-request workflow are linted (`actionlint`, `zizmor`) and simulated locally only. The
  composite action uses bash and POSIX paths: it supports Linux and macOS runners, not Windows
  runners.
- **Windows.** The suite has been run on Linux and on Windows 11 (Python 3.12, paths with a
  space and an accent). Two Windows-only problems found that way are fixed and tested: Git output
  decoded with the locale code page, and rule digests changed by CRLF checkouts.
- **Floating-point output.** JSON reports print bounds at full precision, so the last digit can
  differ between platforms (seen once: a cluster bound differing in the 16th decimal between Linux
  and Windows). The Markdown, HTML and SARIF reports round these values and were byte-identical.
- **Zip archives** are decompressed as a stream without a decompressed-size limit; they are pinned by
  SHA-256 (see THREAT_MODEL.md).
- **Memory.** Each scenario's events are loaded into an in-memory SQLite table. A `compare` over
  the full public data takes about 15 s and peaks at about 1.6 GB of memory (measured, see
  BENCHMARKS.md); GitHub-hosted runners have enough, small machines may not. Very large corpora
  would need on-disk tables or streaming queries.
- **`ci` measures each changed rule separately**, loading the data again for each one: about
  15 s per rule on the full public data. A pull request that changes many rules takes
  proportionally longer.
