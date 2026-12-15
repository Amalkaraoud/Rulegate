# RuleGate compare: Suspicious Process Access To LSASS With Credential-Dumping Access Masks

**Verdict: PASS** (exit code 0, inconclusive policy `strict`)

| Version | Source | SHA-256 |
|---|---|---|
| baseline | `HEAD:rules/rulegate/lsass_suspicious_access.yml` | 21b3126315f1 |
| candidate | `rules/rulegate/lsass_suspicious_access.yml` | 282ec329a9ef |

## Checks

| Rule | Check | Gating | Verdict | Measurement | Reasons |
|---|---|---|---|---|---|
| Suspicious Process Access To LSASS With Credential-Dumping Access Masks | Rule validity (syntax, log source, field names) | yes | **PASS** |  |  |
| Suspicious Process Access To LSASS With Credential-Dumping Access Masks | Regression: scenarios lost or gained | yes | **PASS** | lost: none; new: none |  |
| Suspicious Process Access To LSASS With Credential-Dumping Access Masks | New alerts on labelled background activity | yes | **PASS** | 0 (max 0) |  |
| Suspicious Process Access To LSASS With Credential-Dumping Access Masks | New alerts on benign data (evtx_baseline) | yes | **PASS** | 0 new, 54 removed on evtx_baseline; 0.0 new alerts per host-day; 0 new groups |  |
| Suspicious Process Access To LSASS With Credential-Dumping Access Masks | Alerts on labelled background activity | context | **PASS** | 0 (max 0) |  |
| Suspicious Process Access To LSASS With Credential-Dumping Access Masks | Scenario recall (exact one-sided bound) | context | **INCONCLUSIVE** | 15/16 heldout scenarios (9 clusters); 95% bounds scenario [0.736, 0.997], cluster [0.571, 0.994]; target 0.85 | lower bound 0.571 < 0.85 <= upper bound 0.994: 16 scenarios in 9 clusters cannot establish recall >= 0.85; 16 scenarios come from 9 independent clusters; the scenario count overstates the evidence |
| Suspicious Process Access To LSASS With Credential-Dumping Access Masks | Benign false-positive rate (exact one-sided bounds) (evtx_baseline) | context | **FAIL** | 6261 alerts on 7,401 eligible events (presumed_benign, 3 hosts); 8459.67 per 10k, bounds [7124.99, 9979.93] (phi 61.9243); budget 2; 8422.4 alerts per host-day; 50 alert groups | lower bound 7124.99 per 10k exceeds the budget of 2; measured on presumed_benign data: review the listed alerts |

## Scenarios

| Scenario | Split | Cluster | Events in scope | Expected events |
|---|---|---|---:|---:|
| otrf-empire-mimikatz-logonpasswords | dev | theshire/WORKSTATION5 | 272 | 1 |
| otrf-cmd-lsass-dumpert-syscalls | dev | theshire/WORKSTATION5 | 44 | 2 |
| otrf-rdp-taskmanager-lsass-dump | dev | theshire/WORKSTATION5 | 1962 | 2 |
| otrf-psh-lsass-comsvcs-minidump | dev | theshire/WORKSTATION5 | 68 | 2 |
| e2m-mimikatz-lsass-dump | dev | offsec/FS03 | 1 | 1 |
| e2m-lsassy-comsvcs | dev | offsec/FS03 | 1 | 1 |
| otrf-lsass-campaign-01-kiwi-logonpasswords | heldout | pandalab/MKT01 | 30414 | 1 |
| otrf-lsass-campaign-02-procdump | heldout | pandalab/ACCT01 | 26468 | 3 |
| otrf-lsass-campaign-03-comsvcs | heldout | pandalab/PRD01 | 30074 | 1 |
| otrf-lsass-campaign-04-out-minidump | heldout | pandalab/IT01 | 22871 | 2 |
| otrf-lsass-campaign-05-sharpdump | heldout | pandalab/MKT01 | 30619 | 2 |
| otrf-lsass-campaign-06-dumpert | heldout | pandalab/MKT01 | 31522 | 2 |
| otrf-lsass-campaign-07-nanodump | heldout | pandalab/MKT01 | 30225 | 2 |
| eas-mimikatz-sekurlsa-logonpasswords | heldout | eas/PC04 | 1 | 1 |
| eas-procdump-taskmgr-memdump | heldout | eas/PC04 | 2 | 2 |
| eas-dumpert-andrewspecial | heldout | eas/alice.insecurebank.local | 8 | 4 |
| eas-procdump-process-reflection | heldout | eas/LAPTOP-JU4M3I0E | 3 | 3 |
| eas-invoke-mimikatz-github | heldout | eas/IEWIN7 | 1 | 1 |
| eas-babyshark-mimikatz-powershell | heldout | eas/IEWIN7 | 2 | 2 |
| eas-malseclogon | heldout | eas/MSEDGEWIN10 | 3 | 1 |
| eas-ppldump-knowndll-hijack | heldout | eas/MSEDGEWIN10 | 11 | 2 |
| eas-byovd-zam64-ppldump | heldout | eas/MSEDGEWIN10 | 1 | 1 |

## Per-scenario results: baseline

| Scenario | Detected | Alerts | On expected | Background | Ambiguous | Unexpected |
|---|---|---:|---:|---:|---:|---:|
| otrf-empire-mimikatz-logonpasswords | yes | 1 | 1 | 0 | 0 | 0 |
| otrf-cmd-lsass-dumpert-syscalls | yes | 2 | 2 | 0 | 0 | 0 |
| otrf-rdp-taskmanager-lsass-dump | yes | 3 | 2 | 0 | 1 | 0 |
| otrf-psh-lsass-comsvcs-minidump | yes | 2 | 2 | 0 | 0 | 0 |
| e2m-mimikatz-lsass-dump | yes | 1 | 1 | 0 | 0 | 0 |
| e2m-lsassy-comsvcs | yes | 1 | 1 | 0 | 0 | 0 |
| otrf-lsass-campaign-01-kiwi-logonpasswords | yes | 4 | 1 | 0 | 3 | 0 |
| otrf-lsass-campaign-02-procdump | yes | 4 | 3 | 0 | 1 | 0 |
| otrf-lsass-campaign-03-comsvcs | yes | 3 | 1 | 0 | 2 | 0 |
| otrf-lsass-campaign-04-out-minidump | yes | 1 | 1 | 0 | 0 | 0 |
| otrf-lsass-campaign-05-sharpdump | yes | 1 | 1 | 0 | 0 | 0 |
| otrf-lsass-campaign-06-dumpert | yes | 2 | 2 | 0 | 0 | 0 |
| otrf-lsass-campaign-07-nanodump | yes | 1 | 1 | 0 | 0 | 0 |
| eas-mimikatz-sekurlsa-logonpasswords | yes | 1 | 1 | 0 | 0 | 0 |
| eas-procdump-taskmgr-memdump | yes | 2 | 2 | 0 | 0 | 0 |
| eas-dumpert-andrewspecial | yes | 8 | 4 | 0 | 4 | 0 |
| eas-procdump-process-reflection | yes | 3 | 3 | 0 | 0 | 0 |
| eas-invoke-mimikatz-github | yes | 1 | 1 | 0 | 0 | 0 |
| eas-babyshark-mimikatz-powershell | yes | 2 | 2 | 0 | 0 | 0 |
| eas-malseclogon | yes | 1 | 1 | 0 | 0 | 0 |
| eas-ppldump-knowndll-hijack | **no** | 2 | 0 | 0 | 2 | 0 |
| eas-byovd-zam64-ppldump | yes | 1 | 1 | 0 | 0 | 0 |

Benign `evtx_baseline`: 6315 alerts, 70 groups; top sources: C:\Users\neo\Downloads\procexp64.exe 0x1fffff (3749), C:\Users\User\AppData\Local\Temp\C5317C~1\avastinst4.exe 0x1fffff (2379), C:\Program Files (x86)\Avira\Antivirus\AviraSecurityCenterAgent.exe 0x1fffff (41)

## Per-scenario results: candidate

| Scenario | Detected | Alerts | On expected | Background | Ambiguous | Unexpected |
|---|---|---:|---:|---:|---:|---:|
| otrf-empire-mimikatz-logonpasswords | yes | 1 | 1 | 0 | 0 | 0 |
| otrf-cmd-lsass-dumpert-syscalls | yes | 2 | 2 | 0 | 0 | 0 |
| otrf-rdp-taskmanager-lsass-dump | yes | 3 | 2 | 0 | 1 | 0 |
| otrf-psh-lsass-comsvcs-minidump | yes | 2 | 2 | 0 | 0 | 0 |
| e2m-mimikatz-lsass-dump | yes | 1 | 1 | 0 | 0 | 0 |
| e2m-lsassy-comsvcs | yes | 1 | 1 | 0 | 0 | 0 |
| otrf-lsass-campaign-01-kiwi-logonpasswords | yes | 2 | 1 | 0 | 1 | 0 |
| otrf-lsass-campaign-02-procdump | yes | 3 | 3 | 0 | 0 | 0 |
| otrf-lsass-campaign-03-comsvcs | yes | 2 | 1 | 0 | 1 | 0 |
| otrf-lsass-campaign-04-out-minidump | yes | 1 | 1 | 0 | 0 | 0 |
| otrf-lsass-campaign-05-sharpdump | yes | 1 | 1 | 0 | 0 | 0 |
| otrf-lsass-campaign-06-dumpert | yes | 2 | 2 | 0 | 0 | 0 |
| otrf-lsass-campaign-07-nanodump | yes | 1 | 1 | 0 | 0 | 0 |
| eas-mimikatz-sekurlsa-logonpasswords | yes | 1 | 1 | 0 | 0 | 0 |
| eas-procdump-taskmgr-memdump | yes | 2 | 2 | 0 | 0 | 0 |
| eas-dumpert-andrewspecial | yes | 8 | 4 | 0 | 4 | 0 |
| eas-procdump-process-reflection | yes | 3 | 3 | 0 | 0 | 0 |
| eas-invoke-mimikatz-github | yes | 1 | 1 | 0 | 0 | 0 |
| eas-babyshark-mimikatz-powershell | yes | 2 | 2 | 0 | 0 | 0 |
| eas-malseclogon | yes | 1 | 1 | 0 | 0 | 0 |
| eas-ppldump-knowndll-hijack | **no** | 2 | 0 | 0 | 2 | 0 |
| eas-byovd-zam64-ppldump | yes | 1 | 1 | 0 | 0 | 0 |

Benign `evtx_baseline`: 6261 alerts, 50 groups; top sources: C:\Users\neo\Downloads\procexp64.exe 0x1fffff (3749), C:\Users\User\AppData\Local\Temp\C5317C~1\avastinst4.exe 0x1fffff (2379), C:\Program Files (x86)\Avira\Antivirus\AviraSecurityCenterAgent.exe 0x1fffff (41)

## Data

- Benign corpus `evtx_baseline` (presumed_benign, split test): 7,401 eligible events on 3 hosts; source NextronSystems evtx-baseline (Apache-2.0)

RuleGate 0.3.0, report schema `rulegate.report/1`, generated 2026-12-15T12:00:00Z, config sha256 2933306e3de0. Engine: evtx 0.18.0, pysigma 2.4.0, pysigma-backend-sqlite 2.3.0, pysigma-pipeline-sysmon 3.0.0.
