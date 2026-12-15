# Public dataset inventory for LSASS access detection (Sysmon EID 10)

Author: Amal Karaoud. Checks dated 2026-12-15 unless stated otherwise.

This document records every public source studied for RuleGate's first use case,
*a process opening a handle to `lsass.exe` to read credential material*
(MITRE ATT&CK T1003.001, Sysmon Event ID 10 "ProcessAccess"). It says which
sources are kept, for what role, and why the others are rejected.

All counts below were **measured** on the files themselves by parsing them
(no content was executed). "Eligible event" means: Sysmon channel, EventID 10,
`TargetImage` ending in `\lsass.exe` (case-insensitive).

## 1. Data categories

RuleGate never mixes these categories, never adds them together to reach a
threshold, and labels every result with the category of the data behind it.

| Category | Meaning | May support |
|---|---|---|
| `labeled_malicious` | A documented attack simulation, with the attacking process identified by the dataset's own documentation | Recall, lost/new scenarios |
| `validated_benign` | Collected under a protocol that rules out attacks (controlled lab, positive controls, documented hosts) | FP verdicts (PASS/FAIL) |
| `presumed_benign` | A curated "goodware" baseline published by a third party, not validated by us | FP indicators, INCONCLUSIVE or FAIL only (see METHODOLOGY §5.5) |
| `background` | Non-attack events recorded inside an attack dataset | `must_not_alert` checks with an explicit label; never a rate |
| `ambiguous` | Attacker activity that is not the behaviour under test (e.g. process listing) | Reported, never scored |
| `synthetic` | Hand-written fixtures | Unit tests and the demo only; never experimental evidence |

## 2. Sources kept

### 2.1 OTRF Security-Datasets (Mordor), compound "LSASS campaigns" 01-07

- URL: https://github.com/OTRF/Security-Datasets, path `datasets/compound/LSASS_campaign_0N/`
- Author: Jose Rodriguez (@Cyb3rPandaH), OTRF. Created 2023-08-15 to 2023-09-06.
- Licence: MIT (repository licence). Redistribution and commercial use allowed with the notice.
  RuleGate still downloads at runtime and pins the commit and SHA-256; it does not commit the data.
- Pinned commit: `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87`.
- Collection: VirtualBox lab (domain `pandalab.com`), Windows 10, Metasploit C2, documented
  step by step in `datasets/compound/_metadata/LSASS_campaign_0N.yaml` (with a video per campaign).
- Format: zip of JSON lines (one Windows event per line, Sysmon + Security + PowerShell + others).
- Labeling: the metadata YAML names the dumping tool, its command line and, for campaign 01,
  the PID the attacker migrated into. **This gives a ground truth that does not come from the rule
  under test** (the circularity flagged by the audit).

| Campaign | Host | Events | Eligible | Documented dumping process (ground truth) | Observed access masks |
|---|---|---:|---:|---|---|
| 01 kiwi `sekurlsa::logonpasswords` after `migrate 1400` | MKT01 | 53,698 | 271 | `svchost.exe` PID 1400 (injected Meterpreter) | `0x1010`, CallTrace `UNKNOWN` |
| 02 procdump | ACCT01 | 42,482 | 281 | `procdump.exe` / `procdump64.exe` | `0x1fffff` |
| 03 comsvcs.dll MiniDump | PRD01 | 41,954 | 295 | `rundll32.exe` | `0x1410` |
| 04 Out-Minidump.ps1 (Meterpreter PowerShell) | IT01 | 40,568 | 258 | `winx64_payload.exe` (hosts the PowerShell extension) | `0x1f3fff`, `0x1fffff` |
| 05 SharpDump | MKT01 | 59,707 | 282 | `SharpDump.exe` | `0x1f3fff`, `0x1fffff` |
| 06 Outflank Dumpert | MKT01 | 58,096 | 293 | `Outflank-Dumpert.exe` | `0x1fffff` |
| 07 nanodump | MKT01 | 57,724 | 301 | `nanodump.x64.exe` | `0x1000`, `0x1010` |

Background events in the same files (category `background`): `VBoxService.exe` `0x1400`
(198-255 per file), `svchost.exe` `0x1000`/`0x2000`, `tasklist.exe` `0x1000`,
`CompatTelRunner.exe` `0x1000`, and **`wmiprvse.exe` `0x1410` (campaigns 01, 02, 03)**.
The current RuleGate rule (v0.2) alerts on `wmiprvse.exe 0x1410`, which is a concrete,
reproducible unexpected alert inside public attack data.

Limits and biases: one lab, four hosts, campaigns 01/05/06/07 on the same host (MKT01), so
scenarios are **not independent** and must be clustered by host (METHODOLOGY §4.3).
VirtualBox guest tools dominate the background. The metadata does not describe the endpoint
protection in place, so RuleGate makes no assumption about it.

### 2.2 OTRF Security-Datasets, atomic `credential_access/host`

Same repository, licence and commit. Lab "theshire.local" (2020), Empire / Cobalt-like tooling,
3 hosts (WORKSTATION5, WORKSTATION6, MORDORDC). OTRF publishes a description of each atomic
simulation; the dumping process below was also checked in the events themselves.

| File | Eligible | Dumping process per documentation | Masks | Role |
|---|---:|---|---|---|
| `empire_mimikatz_logonpasswords.zip` | 4 | `powershell.exe` (Invoke-Mimikatz) | `0x1010` | existing dev scenario |
| `cmd_lsass_memory_dumpert_syscalls.zip` | 2 | `Outflank-Dumpert.exe` | `0x1fffff` | existing dev scenario |
| `rdp_interactive_taskmanager_lsass_dump.zip` | 27 | `taskmgr.exe` | `0x1fffff` (+`0x1000/0x1400/0x1410` browsing) | existing dev scenario |
| `psh_lsass_memory_dump_comsvcs.zip` | 2 | `rundll32.exe` | `0x1fffff`, `0x1410` | new dev scenario |
| `empire_mimikatz_lsadump_patch.zip` | 9 | `powershell.exe` | `0x1438` | out of scope (T1003.004), kept as `ambiguous` |
| `empire_over_pth_patch_lsass.zip` | 6 | `powershell.exe` | `0x1010`, `0x1038` | out of scope (T1550.002), `ambiguous` |
| `empire_mimikatz_sam_access.zip` | 1,480 | `powershell.exe` | `0x40` (x1,477) | out of scope (T1003.002), `ambiguous` |
| `empire_powerdump_sam_access.zip` | 1 | `powershell.exe` | `0x1f3fff` | out of scope (T1003.002), `ambiguous` |

### 2.3 EVTX-ATTACK-SAMPLES (Samir Bousseaden)

- URL: https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES
- Licence: **GPL-3.0**. RuleGate does **not** redistribute these files and does not commit
  derived event data. It fetches them at runtime from a pinned commit and verifies SHA-256.
  Distributing a product that bundles these files would bring GPL obligations; see the
  licence note in §5.
- Pinned commit: `4ceed2f4706daf601c212a8f91c113dd85349a2c`.
- Collection: many different machines and dates (author's labs), EVTX format, file names and
  folder names describe the technique. Labels come from the file name and the published
  descriptions, which is weaker than OTRF's metadata: each expected event is defined by the
  tool named in the file name and checked by hand.
- 278 EVTX files parsed; 14 contain eligible events (28 events in total).

| File | Host | Eligible | Dumping process | Mask | Role |
|---|---|---:|---|---|---|
| `sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx` | PC04 | 1 | `mimikatz.exe` | `0x1010` | held-out |
| `sysmon_10_11_lsass_memdump.evtx` | PC04 | 2 | `procdump.exe` (+`taskmgr.exe`) | `0x1fffff` | held-out |
| `sysmon_10_11_outlfank_dumpert_and_andrewspecial_memdump.evtx` | alice.insecurebank.local | 8 | `Outflank-Dumpert.exe`, `AndrewSpecial.exe`, `rundll32.exe` | `0x1fffff` | held-out |
| `sysmon_2x10_lsass_with_different_pid_RtlCreateProcessReflection.evtx` | LAPTOP-JU4M3I0E | 3 | `procdump64.exe` | `0x1fffff` | held-out |
| `sysmon_3_10_Invoke-Mimikatz_hosted_Github.evtx` | IEWIN7 | 1 | `powershell.exe` | `0x143a` | held-out |
| `babyshark_mimikatz_powershell.evtx` | IEWIN7 | 2 | `powershell.exe` | `0x1010` | held-out |
| `tutto_malseclogon.evtx` | MSEDGEWIN10 | 1 | `MalSeclogon.exe` | `0x1410` | held-out |
| `ppl_bypass_ppldump_knowdll_hijack_sysmon_security.evtx` | MSEDGEWIN10 | 4 | `PPLdump.exe` (`0x1000`); `services.exe` is background | `0x1000` | held-out |
| `DE_BYOV_Zam64_CA_Memdump_sysmon_7_10.evtx` | MSEDGEWIN10 | 1 | `ppldump.exe` | `0x1fffff` | held-out |
| `CA_sysmon_hashdump_cmd_meterpreter.evtx` | IEWIN7 | 1 | `voice_mail.msg.exe` (Meterpreter) | `0x1f1fff` | excluded (SAM hashes, T1003.002) |
| `PanacheSysmon_vs_AtomicRedTeam01.evtx` | MSEDGEWIN10 | 1 | `powershell.exe` | `0x1010` | excluded (mixed Atomic run, label unclear) |
| `discovery_meterpreter_ps_cmd_process_listing_sysmon_10.evtx` | IEWIN7 | 1 | `m.exe` process listing | `0x1410` | `ambiguous` (discovery, not dumping) |
| `sysmon_20_21_1_CommandLineEventConsumer.evtx` | IEWIN7 | 1 | `python.exe` | `0x1410` | `ambiguous` |
| `sysmon_privesc_from_admin_to_system_handle_inheritance.evtx` | IEWIN7 | 1 | `python.exe` | `0x101ffb` | `ambiguous` |

Files whose names mention LSASS but contain **no** eligible EID 10 event in this parse
(`sysmon_10_1_memdump_comsvcs_minidump.evtx`, `sysmon_rdrleakdiag_lsass_dump.evtx`, the
4663/4656 Security-log samples, the PowerShell 4104 sample) are recorded as "no eligible
event" and are not scored for this rule family.

### 2.4 EVTX-to-MITRE-Attack (Michel de Crevoisier)

- URL: https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack
- Licence: **CC0 1.0** (public domain dedication). Redistribution allowed; small samples could be
  bundled as fixtures with attribution kept for courtesy.
- Commit inspected: `474856008f037ccd42753f02a631b42690195829` (2026-05-21).
- 131 EVTX parsed (Credential Access, Defense Evasion, Lateral Movement, full APT steps).

| File | Host | Eligible | Dumping process | Mask | Role |
|---|---|---:|---|---|---|
| `ID10-Mimikatz LSASS process dump.evtx` | FS03.offsec.lan | 1 | `mimikatz.exe` | `0x1010` | dev |
| `ID1-LSASS dump with LSASSY (SYSMON).evtx` | FS03.offsec.lan | 1 | `rundll32.exe` (lsassy, comsvcs) | `0x1fffff` | dev |

### 2.5 NextronSystems evtx-baseline (goodware baseline)

- URL: https://github.com/NextronSystems/evtx-baseline (release assets; tags v0.8 to v0.8.5 point to
  the same commit `394bd48`). Assets of release v0.8.2 were downloaded and hashed.
- Licence: Apache-2.0 (repository). Redistribution allowed with notice; RuleGate downloads at runtime.
- Collection (per the repository README): clean virtual machines with Sysmon
  (`sysmonconfig-trace`), with documented ordinary user and admin activity. SigmaHQ runs its
  "goodlog" CI job on three of these baselines and keeps an allow-list of known false positives
  (`.github/workflows/known-FPs.csv` in SigmaHQ).
- Category: **`presumed_benign`**. It is curated by a vendor, not validated by us; some activity is
  security tooling (THOR scanner `thor64.exe`, Process Explorer, antivirus installers) and some
  processes have unclear provenance (`target.exe` under `%TEMP%`, which SigmaHQ also lists as a
  known FP source).

| Asset (v0.8.2) | SHA-256 (archive) | Host | Sysmon records | Time span (UTC) | Eligible | Rule v0.2 alerts |
|---|---|---|---:|---|---:|---:|
| `win7-x86.tgz` | `e755f3cd…2b9f` | evtx-PC | 126,036 | 2022-04-04 11:18 to 12:48 | 1 | 0 |
| `win2022-evtx.tgz` | `29406757…c4aab2` | WIN-TKC15D7KHUR | 171,018 | 2022-04-04 13:07 to 14:14 | 8 | 3 |
| `win10-client.tgz` | `d48f1b32…b6808e` | DESKTOP-A8CALR3 | 749,437 | 2022-02-08 11:41 to 12:45 | 61 | 31 |
| `win2022-ad.tgz` | `dde89557…34ec1` | WIN-FPV0DSIC9O6 (2 spellings) | 428,776 | 2022-04-07 08:10 to 17:44 | 92 | 35 |
| `win11-client.tgz` | `6caab839…0ff0202` | DESKTOP-6D0DBMB | 1,725,102 (see note) | 2022-03-01 16:52 to 03-02 18:29 | 166 | 86 |
| `win11-client-2023.tgz` | `739079e6…e117` | WinDev2310Eval | 1,441,177 | 2023-11-05 22:52 to 11-06 02:04 | 2,562 | 2,513 |
| `win2022-0-20348-azure.tgz` | `4b3337d8…a5a73` | Agamemnon | 1,393,959 | 2022-09-18 09:32 to 14:37 | 4,747 | 3,767 |
| **Total** | | **7 hosts** | | about 46 host-hours | **7,637** | **6,435** |

Note on `win11-client`: the EVTX parser stops at record 1,725,103 ("record BinXML slice is out
of bounds", last chunk of a 1.74 GB file). RuleGate's reader must report this as a data-quality
event, never drop it silently.

Concentration: two processes make most eligible events (`procexp64.exe` 4,685 of 4,747 on the
Azure host; `avastinst4.exe` 2,379 of 2,562 on WinDev2310Eval). The largest host holds 62% of the
eligible events, above the protocol's 50% host-share limit.

**Consequences, measured:**
1. N = 7,637 < 15,000, so even with zero alerts the 95% upper bound would be 3.9 per 10,000,
   above the 2 per 10,000 budget: an FP **PASS** is impossible on this corpus. The honest verdict
   for any rule is at best INCONCLUSIVE.
2. The current gating rule `lsass_suspicious_access.yml` alerts on 6,435 of 7,637 eligible events
   (84%). Outside the two dominant tools it still alerts on `msiexec.exe`, `MRT.exe`,
   `Sysmon64.exe`, `wininit.exe`, `csrss.exe`, `DropboxUpdate.exe`, `wmiprvse.exe`. The lower
   confidence bound is far above the budget: on this presumed-benign data the rule would be
   **FAIL**, which confirms audit point 9.
3. SigmaHQ's `proc_access_win_lsass_memdump.yml` alerts on 2,386 + 3,749 events, all on the two
   hosts SigmaHQ already allow-lists in its own CI.

### 2.6 Splunk attack_data (metadata only in this environment)

- URL: https://github.com/splunk/attack_data, path `datasets/attack_techniques/T1003.001/`
- Licence: Apache-2.0. Files are stored with Git LFS.
- Pinned commit: `1ab5319331778dda9070637eb5221225dfec853b`.
- LFS pointers record the content hash, which RuleGate can use as its SHA-256 pin:

| File | SHA-256 | Size (bytes) |
|---|---|---:|
| `atomic_red_team/windows-sysmon.log` | `a1905850598f1e943708c3329190e29c6cb046389c1575cb2afd6369b5f269f1` | 14,235,927 |
| `atomic_red_team/windows-sysmon_creddump.log` | `a37b69dce32eaff6b5c1fdb4bb9cbea6dec78a4fbd22cd41362ab0e377f075ef` | 65,428 |
| `atomic_red_team/createdump_windows-sysmon.log` | `b898327b2b446ba63c13934d50c899eb4b2ee2c722a7c6c4a1dae6c515720001` | 10,636 |

- Status: **BLOCKED here**. The LFS media host is refused by this environment's network policy, so
  the content was not inspected. It is a good candidate for a later run on a normal machine
  (Atomic Red Team tests: WCE, procdump, comsvcs, direct syscalls, pypykatz, mimikatz). Labels
  come from Atomic test IDs, and the files mix several tests, so per-test windows would have to be
  reconstructed from timestamps.

## 3. Proposed split (no leakage)

The split is by **provenance and environment**, decided before any rule change and committed
first (held-out manifest).

| Split | Sources | Scenarios | Independent environments |
|---|---|---:|---|
| dev (tuning allowed) | OTRF atomic (4), EVTX-to-MITRE-Attack (2) | 6 | theshire lab 2020, offsec.lan lab |
| held-out (no tuning) | OTRF compound (7), EVTX-ATTACK-SAMPLES (9) | 16 | pandalab 2023 (4 hosts), 5 author lab hosts |
| benign dev | evtx-baseline win7, win10, win11, win2022-evtx | 236 eligible | 4 hosts |
| benign test | evtx-baseline win2022-ad, win11-2023, azure | 7,401 eligible | 3 hosts |

Sixteen held-out scenarios with zero misses give a one-sided 95% Clopper-Pearson lower bound of
0.829 on scenario recall, and they come from 9 host clusters; 19 independent scenarios would be
needed to reach 0.85 (METHODOLOGY §4.1). The reports state this instead of hiding it. Manifests:
`datasets/attack/manifest.yaml` and `dev_evtx_to_mitre.yaml` (dev),
`heldout_otrf_compound.yaml` and `heldout_evtx_attack_samples.yaml` (held-out).

## 4. Sources studied and rejected

| Source | Reason for rejection (for this use case) |
|---|---|
| LANL "Comprehensive, Multi-Source Cyber-Security Events" / "Unified Host and Network" | Aggregated authentication, process and flow records, no Sysmon EID 10, no LSASS handle access fields |
| DARPA OpTC | eCAR/ECAR telemetry from a different sensor; no Sysmon `GrantedAccess`/`CallTrace`; very large; would need a semantic mapping that changes what is measured |
| DARPA Transparent Computing (TC) | CDM provenance graphs (Linux, FreeBSD, Windows), no Sysmon ProcessAccess |
| LogHub (Windows CBS) | Component-servicing logs, not security telemetry |
| Kaggle / Hugging Face "Sysmon" uploads | Re-uploads without stable provenance, often without licence or with mixed origins; no documented ground truth |
| Zenodo / Figshare / IEEE DataPort | No Sysmon EID 10 LSASS dataset with documented ground truth found in this search; IEEE DataPort downloads need an account, which was not created |
| Atomic Red Team (repository) | Test definitions, not telemetry; used only as the label source for Splunk attack_data |
| Splunk attack_data | Kept as a candidate (§2.6) but blocked in this environment |

Search scope: GitHub repositories named above, their linked documentation, SigmaHQ's CI
workflows, and web searches on 2026-12-15. Absence of a source here means "not found in this
search", not "does not exist".

## 5. Licence notes for your ownership

- RuleGate's code stays yours ("All Rights Reserved", unchanged).
- SigmaHQ rules copied in `rules/sigmahq/` are under the Detection Rule License 1.1: attribution
  is required, and they remain the authors' work. They are third-party content inside the repo.
- EVTX-ATTACK-SAMPLES is GPL-3.0: never bundle these files with a distributed product. Runtime
  download by the user keeps RuleGate's licence independent.
- OTRF (MIT), evtx-baseline and Splunk attack_data (Apache-2.0): runtime download with the
  licence notice in this document.
- EVTX-to-MITRE-Attack (CC0): the only source here whose files could be bundled as test fixtures
  without conditions.
