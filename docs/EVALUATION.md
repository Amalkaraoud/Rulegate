# Evaluation on public data (v0.3 judgement, v0.5 regression check)

Author: Amal Karaoud. Every number below comes from a RuleGate run on 2026-12-15 or 2026-12-16
(Linux, Python 3.12 or 3.13) on public data pinned in `datasets/`. No number was re-run to
improve it. The method is in
[METHODOLOGY.md](METHODOLOGY.md); the datasets, their provenance and licences are in
[research/DATASETS.md](research/DATASETS.md).

## 1. Data used

| Split | Content | Category | Clusters |
|---|---|---|---|
| dev | 4 OTRF atomic recordings (theshire lab) and 2 EVTX-to-MITRE-Attack samples | `labeled_malicious` | 2 |
| held-out | 7 OTRF compound LSASS campaigns and 9 EVTX-ATTACK-SAMPLES files | `labeled_malicious` | 9 |
| benign dev | EVTX baseline v0.8.2, 4 hosts, 236 eligible EID 10 events to LSASS | `presumed_benign` | 4 hosts |
| benign test | EVTX baseline v0.8.2, 3 hosts, 7,401 eligible events | `presumed_benign` | 3 hosts |

Inside the attack recordings, non-attack accesses to LSASS (VirtualBox service, WMI provider
host, Task Manager browsing, and so on) are labelled `must_not_alert`; attacker actions that are
not credential dumping are labelled `ambiguous` and never scored. The labels come from each
dataset's own documentation, not from the rule's output.

## 2. The v0.3 rule revision

The gated rule `rules/rulegate/lsass_suspicious_access.yml` was revised on the dev split only:
it keeps the same access-mask selection and adds an exclusion for a short list of Windows
components (exact `SourceImage` paths of msiexec, wininit, csrss, MRT and WmiPrvSE) unless the
call trace shows a dumping library (`dbgcore.dll`, `dbghelp.dll`, `comsvcs.dll`) or an
unknown module.

### 2.1 Tuning on dev

| Version | Dev recall | Benign dev alerts |
|---|---|---|
| v0.2 rule (commit 543afb4) | 6/6 | 120 of 236 eligible events |
| v0.3 revision | 6/6 | 26 of 236 eligible events |

The 26 remaining alerts come from updaters and agents (Dropbox updater, including copies run from
`%TEMP%`, SNMP service, Dropbox, Office Click-to-Run). They are not excluded: an exclusion by
process name in a user-writable folder would be easy to abuse. The benign rate therefore still
fails the budget of 2 per 10,000 events, and the dev data is presumed benign, so this is a
measurement of noise, not a validated false-positive rate.

### 2.2 Single held-out judgement

Once the revision was frozen, one `compare` run judged it against the v0.2 rule on all data,
held-out included. The rule digests were recorded before the run (baseline `21b3126315f1…`,
candidate `282ec329a9ef…`). The held-out data had not been used for tuning, with one caveat:
WmiPrvSE accesses were seen while labelling the held-out campaigns, before the exclusion list
was written (see METHODOLOGY §9).

```
SOURCE_DATE_EPOCH=1797336000 rulegate compare \
  --candidate rules/rulegate/lsass_suspicious_access.yml --baseline-ref HEAD \
  --report-dir docs/evaluation/2026-12-15-lsass-revision
```

`HEAD` was commit 543afb4, which holds the v0.2 rule; once the revision is committed, reproduce with `--baseline-ref 543afb4`. The reports are committed in
`docs/evaluation/2026-12-15-lsass-revision/` (Markdown, JSON, HTML, SARIF).

| Check | Gating | Verdict | Measurement |
|---|---|---|---|
| Rule validity | yes | PASS | |
| Scenarios lost or gained | yes | PASS | lost none, new none |
| New alerts on labelled background activity | yes | PASS | 0 (max 0) |
| New alerts on benign data | yes | PASS | 0 new, 54 removed |
| Held-out recall of the candidate | context | INCONCLUSIVE | 15/16 scenarios in 9 clusters; 95 % bounds: scenario [0.736, 0.997], cluster [0.571, 0.994]; target 0.85 |
| Benign rate of the candidate | context | FAIL | 6,261 alerts on 7,401 test events; 8,459.7 per 10,000, bounds [7,125.0, 9,979.9], over-dispersion φ 61.9; presumed benign |

**Verdict: PASS, exit 0.** The revision loses no scenario and adds no alert anywhere; it removes
54 benign test alerts. Both versions miss the same held-out scenario,
`eas-ppldump-knowndll-hijack` (PPLdump, access mask `0x1000`, which the rule does not select).

What this does not show: that the rule reaches 85 % recall (16 scenarios from 9 clusters cannot
establish it, whatever the hit rate), or that it is quiet on real workstations (the benign
test data is dominated by Process Explorer and an antivirus installer, both of which open LSASS
with full access).

Why the same revision removed 78 % of the benign alerts on dev and 0.9 % on test is analysed in
[research/GAP_ANALYSIS.md](research/GAP_ANALYSIS.md): the revision removes every alert from the
components it targets on both splits and nothing else, and the gap comes from the mix of
processes in each split.


## 3. A realistic regression on real data (0.5, 2026-12-16)

To show that the gate catches a real tuning mistake, two candidate edits of the current rule were
gated with `rulegate ci --base-ref main` in a copy of the repository holding exactly what the
`RuleGate rule gate` workflow downloads (the 22 attack scenarios and the benign test split):

| Candidate | Benign test alerts | Scenarios lost | Verdict | Exit |
|---|---:|---|---|---:|
| Exclude `C:\Program Files\Malwarebytes\Anti-Malware\MBAMService.exe` **and** drop mask `0x1fffff` | 6,261 → 29 (6,232 removed) | 11 | **FAIL** | 1 |
| Exclude the Malwarebytes service only | 6,261 → 6,250 (11 removed) | none | **PASS** | 0 |

The 11 lost scenarios (8 held-out, 3 dev): `e2m-lsassy-comsvcs`, `eas-byovd-zam64-ppldump`,
`eas-dumpert-andrewspecial`, `eas-procdump-process-reflection`, `eas-procdump-taskmgr-memdump`,
`otrf-cmd-lsass-dumpert-syscalls`, `otrf-lsass-campaign-02-procdump`,
`otrf-lsass-campaign-04-out-minidump`, `otrf-lsass-campaign-05-sharpdump`,
`otrf-lsass-campaign-06-dumpert`, `otrf-rdp-taskmanager-lsass-dump`. Each run took about 16 s
once the data was cached.

The first edit is the tempting one: it removes 99.5 % of the benign noise, because Process
Explorer and the Avast installer open LSASS with `0x1fffff` (research/GAP_ANALYSIS.md), but it
also stops detecting most dumpers, which ask for the same access. This is the kind of change the
differential gate exists to stop. The same steps on a real GitHub pull request are described in
[PR_DEMO.md](PR_DEMO.md) ("On GitHub"); their result is recorded there once the owner runs them.

## 4. SigmaHQ rules on the same data

Thirteen SigmaHQ `process_access` rules targeting LSASS were downloaded from the SigmaHQ
repository (main branch, 2026-12-15, Detection Rule License 1.1) into a scratch folder and run
with `rulegate evaluate` on the full configuration. They are references, not gated rules, and this
run happened after the judgement above, so it did not influence the revision.

| SigmaHQ rule | Held-out recall | Benign test alerts | Note |
|---|---|---:|---|
| `proc_access_win_lsass_memdump` | 9/16 | 6,135 | FAIL on the benign budget |
| `proc_access_win_lsass_dump_keyword_image` | 8/16 | | |
| `proc_access_win_lsass_susp_source_process` | 3/16 | 2,391 | |
| `proc_access_win_lsass_powershell_access` | 2/16 | | |
| `proc_access_win_lsass_dump_comsvcs_dll` | 1/16 | | |
| `proc_access_win_lsass_susp_access_flag` | 1/16 | | |
| six other rules | 0/16 | | |
| `proc_access_win_lsass_uncommon_access_flag` | ERROR | | uses `SourceCommandLine`, which Sysmon EID 10 does not have |

Benign alert counts were recorded only for the two noisiest rules. Taken together, the
twelve rules that ran detect 17 of the 22 scenarios, 12 of the 16 held-out ones; they miss
`eas-malseclogon`, `eas-mimikatz-sekurlsa-logonpasswords`, `eas-ppldump-knowndll-hijack` and
`otrf-lsass-campaign-01-kiwi-logonpasswords`. Their union produces at least 6,135 benign test
alerts. The RuleGate rule detects 15 of the 16 held-out scenarios with a comparable benign alert
count on this presumed benign data.

The `uncommon_access_flag` result shows a v0.3 safeguard at work: v0.2 would have measured that
rule as silent, which looks like zero false positives.

Digests of the files used (first 16 hex characters of SHA-256):

```
5e96053298094d53 proc_access_win_hktl_handlekatz_lsass_access.yml
f5d1a158c4cce63d proc_access_win_lsass_dump_comsvcs_dll.yml
233028142e66b0de proc_access_win_lsass_dump_keyword_image.yml
653d00d75ea4d386 proc_access_win_lsass_memdump.yml
cf7e9d01a03cfdf8 proc_access_win_lsass_powershell_access.yml
2ab74b2409374cfb proc_access_win_lsass_python_based_tool.yml
b4a9bbf215e5f903 proc_access_win_lsass_remote_access_trough_winrm.yml
48ab68741167fa31 proc_access_win_lsass_seclogon_access.yml
6228b055055394d3 proc_access_win_lsass_susp_access_flag.yml
60108446c7223f6c proc_access_win_lsass_susp_source_process.yml
1520118e1cc3f4f2 proc_access_win_lsass_uncommon_access_flag.yml
c5170a13e3d7370d proc_access_win_lsass_werfault.yml
ab1223450ca88a27 proc_access_win_lsass_whitelisted_process_names.yml
```

## 5. Reading these results

- The differential verdict is the decision; the absolute recall and benign rate are context.
- A validated benign corpus (protocol in [BENIGN_PROTOCOL.md](BENIGN_PROTOCOL.md)) is the main
  missing piece for a false-positive PASS. Public "goodware" baselines are noisy by design.
- More held-out clusters, not more scenarios from the same lab, are what would narrow the recall
  bound.
