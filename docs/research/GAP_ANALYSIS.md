# Why the v0.3 revision removed 78 % of benign alerts on dev and 0.9 % on test

Author: Amal Karaoud. Analysis of 2026-12-15 on the public benign corpus (NextronSystems
evtx-baseline v0.8.2, `presumed_benign`). It reads data that has already been used: the
held-out judgement of the revision happened before it (EVALUATION.md 2.2), and nothing here
changes a rule, a threshold, a label or a split.

## 1. The question

The v0.3 revision of `rules/rulegate/lsass_suspicious_access.yml` (tuned on dev only) gave:

| Benign split | Events | v0.2 alerts | v0.3 alerts | Relative change |
|---|---:|---:|---:|---:|
| dev (4 hosts) | 236 | 120 | 26 | −78.33 % |
| test (3 hosts) | 7,401 | 6,315 | 6,261 | −0.86 % |

A gap this large between a tuning set and a test set usually signals overfitting: a change that
works on the examples it was fitted to and not beyond. This note tests that explanation against
another one, a change in what the two splits contain.

## 2. Method

`tools/benign_breakdown.py` runs both versions (v0.2 from commit 543afb4, v0.3 from the working
tree) on every prepared host of the corpus and groups the alerts by split and by the file name of
`SourceImage`:

```
python tools/benign_breakdown.py --baseline-ref 543afb4 --rule rules/rulegate/lsass_suspicious_access.yml
```

The totals it reports match the published evaluation exactly (120 → 26 on dev, 6,315 → 6,261 on
test), and `tests/test_benign_breakdown.py` checks the v0.3 totals when the data is present.

## 3. Result

The revision excludes five Windows components (msiexec, wininit, csrss, MRT, WmiPrvSE, by exact
path, unless the call trace shows a dump library or unknown code). Grouping the alerts by whether
the revision targets their source:

| Source of the v0.2 alerts | dev v0.2 → v0.3 | test v0.2 → v0.3 |
|---|---:|---:|
| The five excluded components | 94 → 0 (−100 %) | 54 → 0 (−100 %) |
| Process Explorer (`procexp64.exe`) | absent | 3,750 → 3,750 |
| Avast installer (`avastinst4.exe`) | absent | 2,379 → 2,379 |
| Every other process | 26 → 26 (0 %) | 132 → 132 (0 %) |
| **Total** | **120 → 26** | **6,315 → 6,261** |

Within each group the effect is the same on both splits: every alert from an excluded component
disappears, and no other alert changes. The relative change of the total is therefore exactly the
share of the excluded components in the baseline alerts: 94/120 = 78.33 % on dev, 54/6,315 =
0.86 % on test. The whole gap comes from the mix of processes, not from the rule behaving
differently on unseen hosts.

Two processes absent from dev make 97.0 % of the test alerts (6,129 of 6,315). Both open LSASS
with `PROCESS_ALL_ACCESS` (`0x1fffff`: 3,749 of Process Explorer's 4,685 accesses and all 2,379 of
the Avast installer's), which is the access a dumping tool asks for. They sit on two of the three
test hosts, which is also why the benign rate's over-dispersion is so high (φ = 61.9).

## 4. What this shows and what it does not

- **No sign of overfitting in the exclusion.** On the components it targets, the exclusion
  generalises fully to hosts never inspected (100 % on both splits), and it removes nothing else.
  This rests on five components and two splits; it says nothing about components that appear in
  neither.
- **A relative reduction is not a portable measure.** The same rule change gives −78 % or −0.9 %
  depending on which processes a corpus contains. Reports should give the change per source
  process (or per process family) beside the total, so that a reader can tell a change in the
  rule from a change in the data.
- **The test noise is a labelling question as much as a rule question.** Process Explorer and an
  antivirus installer opening LSASS with full access are legitimate here, but at the level of a
  Sysmon EID 10 event they are what a dumping tool does, and Process Explorer can write an LSASS
  dump. Excluding them by name would be easy to abuse (a renamed tool inherits the exclusion).
  Calling these 6,129 alerts false positives assumes an answer to that question.
- **The held-out test data stays consumed.** This analysis is descriptive. Using it to tune the
  rule, to relabel these events or to move hosts between splits would turn test data into
  training data, and the next judgement would need new data.

## 5. Consequences for the method

1. **Report per-source effects.** A later version can add the per-process breakdown to the
   `compare` report (today it lists only the top sources of *new* alerts). Proposed, not
   implemented.
2. **Decide the status of dual-use tools before the next corpus is collected, not after.**
   One option is a label for administrator and security tools that legitimately open LSASS with
   full access (scored apart, like `ambiguous`), fixed in the benign protocol before any data is
   seen. Applied to the current corpus it would be relabelling after the fact; it is a decision
   for the author, not made here.
3. **Measure the benign rate on an independent corpus** whose mix of processes is documented
   (docs/BENIGN_PROTOCOL.md), so that the rate is not dominated by two tools on two hosts.

## 6. Reproduce

Needs the public data (`rulegate datasets fetch`, then `rulegate datasets prepare`). The script
reads the corpus and both rule versions and writes nothing unless `--json` is given.
