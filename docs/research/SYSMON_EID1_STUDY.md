# Study: a gate for Sysmon EID 1 (process creation) for T1003.001

Question: should RuleGate gate process-creation rules (Sysmon EID 1) for LSASS credential
dumping, next to the EID 10 (process access) rules it gates today? This is a study, written
before any implementation. **Nothing here is implemented.** Measurements were taken on
2026-12-15 on the public attack files that RuleGate already uses.

Conclusion first: **not in 0.4, and not in 0.5** (re-examined 2026-12-16: same data, same conclusion). The public data holds labelled EID 1 evidence in 5 independent
held-out clusters, and the recall gate needs at least 19 clusters, all detected, to reach PASS.
An EID 1 gate built now could never conclude on recall. The work worth doing first is listed in
section 6.

## 1. What EID 1 could add, and what it cannot

EID 1 records a new process with its image, command line, parent and hashes. For T1003.001 it
sees the tools that are started as their own process with a telling command line:
`procdump -ma lsass.exe`, `rundll32 comsvcs.dll MiniDump <pid> <file> full`, nanodump, Dumpert,
PPLdump. It does not depend on the access mask, which EID 10 rules lean on.

It cannot see dumping done inside an existing process: Mimikatz loaded in PowerShell
(Invoke-Mimikatz, Empire), the Task Manager "Create dump file" menu, or a dump through process
reflection. For those, EID 10 stays the only evidence. EID 1 would complement EID 10, not replace
it.

## 2. Evidence in the public data (measured)

```bash
python tools/event_inventory.py data/cache/* --json inventory.json \
    --pattern "lsass|comsvcs|minidump|procdump|sekurlsa|nanodump|dumpert|ppldump|mimikatz|lsassy|pypykatz|taskmgr"
```

| | Files | Sysmon EID 1 | Sysmon EID 10 | Files with an EID 1 event matching the pattern |
|---|---:|---:|---:|---:|
| All attack files | 22 | 989 | 204,573 | 12 (17 events) |
| Held-out | 16 | | | 7 scenarios in **5 clusters** |
| Dev | 6 | | | 5 |

The pattern is a heuristic for the size of the evidence, not a label: it counts the launch of
Task Manager and of Mimikatz, which are not dump commands themselves, and it would miss a dumper
renamed to something innocuous. The 10 files without a match are either in-process dumping
(section 1: Invoke-Mimikatz, the Babyshark and Empire PowerShell samples, Mimikatz sekurlsa, the
procdump reflection and Task Manager samples) or captures that hold no process creation for the
dumper (MalSecLogon, OTRF campaigns 01, 04 and 05).

Held-out clusters with a dump command in EID 1: eas/alice.insecurebank.local, eas/MSEDGEWIN10 (two
scenarios), pandalab/ACCT01, pandalab/PRD01, pandalab/MKT01 (two scenarios).

## 3. What the recall gate could conclude

The gate asks for recall of at least 0.85, counted by cluster, on the lower Clopper-Pearson bound
at 95 % (METHODOLOGY 2.1). With every cluster detected, the lower bound is:

| Clusters, all detected | 5 | 9 | 18 | 19 | 20 | 30 |
|---|---:|---:|---:|---:|---:|---:|
| Lower bound | 0.549 | 0.717 | 0.847 | 0.854 | 0.861 | 0.905 |

(values from `rulegate.gate.clopper_pearson(c, c, 0.95)`.)
With 5 clusters an EID 1 rule would be INCONCLUSIVE on recall whatever it does. That is the
correct answer, but a gate that can only say INCONCLUSIVE adds cost without a decision. The EID 10
gate has the same problem in a milder form (9 held-out clusters, LIMITATIONS.md).

## 4. The benign side

- **Denominator.** For EID 10 the denominator is the accesses to LSASS: a narrow, stable set. For
  EID 1 it would be every process creation, or a subset chosen by policy. The budget (2 per
  10,000) and `N_min` (about 15,000 eligible events) would have to be set again for that base.
- **Volume.** Not measured: the NextronSystems archives are deleted after preparation, which keeps
  only EID 10. `rulegate datasets fetch` followed by the inventory above on the extracted logs
  gives the count.
- **Variety.** Process creations depend much more on installed software and user activity than
  accesses to LSASS. A false-positive rate measured on 7 vendor hosts would generalise less.
- **Confidentiality.** Command lines carry secrets: passwords passed as arguments, tokens, file
  names. RuleGate's export replaces user, host and domain names, profile paths and SIDs, but not
  secrets inside a command line. A benign EID 1 corpus from a lab would need a redaction step and
  a review before it leaves the lab.

## 5. What the engine and the gate would need

- **One denominator per log source.** Today one denominator (EID 10, target `lsass.exe`) is common
  to every rule (BENIGN_PROTOCOL 4.1). EID 1 needs its own, chosen by the rule's Sigma
  `logsource` category. The prepared cache is already keyed by the denominator's filter, so a
  second one can be prepared beside the first.
- **Base-field validation** for EID 1 (Image, CommandLine, ParentImage, OriginalFileName), like the
  EID 10 checks on GrantedAccess and the images.
- **Labels.** Scenario `expected` criteria are field criteria and look generic; an EID 1 scenario
  would name the process-creation event of the dump command. To be confirmed by a test.
- **SIEM parity** on command lines: quoting, case, Unicode and truncation differ between
  forwarders (docs/SIEM_ADAPTERS.md).
- **Known evasions**, from public write-ups and not tested here: renamed binaries (OriginalFileName
  helps), `comsvcs.dll` called by ordinal, caret and environment-variable obfuscation, and
  command-line argument spoofing, where the logged command line is not the one that runs.

## 6. Recommendation

1. Write an ADR for per-log-source denominators before any EID 1 code.
2. Gather labelled EID 1 evidence from at least 19 independent clusters, counted with
   `tools/event_inventory.py` before writing a rule. Candidate sources: Splunk attack_data
   (T1003.001, blocked in this environment, research/DATASETS.md 2.6), OTRF atomic datasets, and
   Atomic Red Team T1003.001 tests run on dedicated lab machines, never on a personal computer.
3. Build a benign EID 1 corpus with command-line redaction (section 4) under
   docs/BENIGN_CORPUS_PROTOCOL.md.
4. Only then implement, with the decision policy unchanged.

The smallest test that could change this conclusion: count independent clusters with a dump
command in EID 1 in one new public source. If one source alone gives 15 or more, steps 2 to 4
become realistic within one version.

## 7. A note on blindness

While preparing this study, the command lines of the matching EID 1 events of held-out files were
read, before `tools/event_inventory.py --show` refused to print them for held-out files. For a
future EID 1 rule those 7 held-out scenarios are therefore not blind: a gate for EID 1 needs new
held-out data. The EID 10 held-out set was already consumed by the v0.3 revision.
