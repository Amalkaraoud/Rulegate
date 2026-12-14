# Lab procedure: provisioning (P0) and the 24 h pilot (P1, P2)

This folder holds what runs **on the lab hosts** for the benign corpus of
[docs/BENIGN_PROTOCOL.md](../docs/BENIGN_PROTOCOL.md). Everything else runs on the analysis
machine with `python -m rulegate`.

| File | Runs on | Purpose |
|---|---|---|
| `sysmon/rulegate-lsass.xml` | each host | Sysmon configuration: event 10 for `\lsass.exe`, no `GrantedAccess` filter, every other event type off |
| `check-host.ps1` | each host | P0 record: split, Sysmon version and rules, log size, OS build, security products. Changes nothing |
| `workload.ps1` | each host | Benign activity, hourly scheduled task, daily reboot |
| `collect.ps1` | each host | Exports the Sysmon log for an exact UTC window, with a SHA-256 and integrity checks. Changes nothing |

**Pinned values**

- Configuration file SHA-256:
  `bb8a53af2daafe04c43ed27d91c1342807ba35b4c5ad1c3e3a75a4ecb7c27150`
  (Git never converts its line endings: see `.gitattributes`).
- Sysmon 15 or later (configuration schema 4.90), the **same binary** on every host.

Run the scripts from an **elevated Windows PowerShell** with
`powershell -NoProfile -ExecutionPolicy Bypass -File <script> ...`. They are ASCII-only, so
Windows PowerShell 5.1 reads them correctly in any locale.

## 1. Hosts

- **At least 4 Windows hosts**: 2 for `dev` and 2 for `test`. The split is by host and is chosen
  before the pilot.
- **Fresh installs.** A full clone of a clean installation is fine, provided the source has not
  been used for anything else and no offensive tool ever runs on it.
- **One name per host.** Rename each clone (`Rename-Computer -NewName LAB02 -Restart`).
  - Deduplication works on (`Computer`, `EventRecordID`), so two hosts with the same name would
    merge their events.
  - In VirtualBox, generate new MAC addresses when cloning.
  - A clone keeps the Sysmon log of its source: the same events, with the source's name and
    record ids. Until the rename reboot it also logs its own events under the source's name.
    Export only a window that starts after the rename, as `collect.ps1` does: an export of the
    whole log mixes hosts. `size` reports events named after another host and does not count
    them, but it cannot tell the source's own copy of that shared history from later events.
  - Clones keep the same machine SID. That does not matter for workgroup hosts; run
    `sysprep /generalize` before any domain join.
- **Resources.** About 4 GB of RAM and 2 vCPUs per host. Put the hosts on a VirtualBox NAT network
  or internal network, so that they can reach each other for RDP.
- **Clock.** Keep the clocks synchronised (Guest Additions or Windows time): collection windows
  are in UTC.

## 2. Provisioning each host (P0)

1. **Copy the files.** Copy this `lab` folder to `C:\RuleGate\lab`, as files (shared folder, ISO,
   USB). Never retype the configuration: one changed byte gives another hash.
2. **Get Sysmon.** Download Sysmon from Sysinternals once, and copy the same `Sysmon64.exe` to
   every host.
3. **Install Sysmon with the lab configuration**, or apply it if Sysmon is already there:

   ```powershell
   C:\Tools\Sysmon64.exe -accepteula -i C:\RuleGate\lab\sysmon\rulegate-lsass.xml   # new install
   C:\Tools\Sysmon64.exe -c C:\RuleGate\lab\sysmon\rulegate-lsass.xml               # already installed
   C:\Tools\Sysmon64.exe -c                                                         # shows the active configuration
   ```

   On the first host, check that Sysmon accepts the file and shows `ProcessAccess` with
   `TargetImage end with \lsass.exe` and no other rule.
4. **Enlarge the Sysmon log** so that nothing is overwritten between two collections:

   ```powershell
   wevtutil sl Microsoft-Windows-Sysmon/Operational /ms:1073741824
   ```

5. **Record the host.** Pick `dev` or `test` for this host, then run:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File C:\RuleGate\lab\check-host.ps1 -Split dev -OutDir C:\RuleGate\out
   ```

   - Add `-ExtraProducts "Vendor EDR"` for any security agent that Windows Security Center does
     not list.
   - Fix every `fail`, then run the check again.
   - A `warn` on `sysmon-config` means that Sysmon reports a configuration hash other than the
     file's SHA-256. `lab-check` then relies on the active-rule fingerprints, which must be equal
     on all hosts.
6. **Bring the record back.** Copy `C:\RuleGate\out\<NAME>.host.json` to `data\lab\` on the
   analysis machine. It holds the real host name and machine SID, and `data/` is ignored by Git.

**On the analysis machine**, with the one key of the campaign:

```powershell
python -m rulegate lab-check data\lab --key-file D:\keys\campaign.key --write-pilot datasets\benign\pilot.yaml
```

- `lab-check` passes only with:
  - at least 4 hosts, at least 2 per split;
  - distinct names;
  - one Sysmon version and binary, one configuration file and the same active rules everywhere;
  - no failed host check.
- It prints keyed host tokens, never the real names.
- With `--write-pilot` it writes the pilot manifest, with the split fixed and the hashes left to
  fill. Commit that file (signed) **before the pilot**, so history shows that the split preceded
  the data.

## 3. The 24 h pilot (P1)

1. **Start the workload** on each host:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File C:\RuleGate\lab\workload.ps1 -Install -ProcExpPath C:\Tools\procexp64.exe
   ```

   - **Tasks registered:**
     - `\RuleGate\Workload` runs every hour. It covers Task Manager, Process Explorer,
       administration queries, Notepad, Edge and a robocopy backup, plus a Defender quick scan,
       a Windows Update search and gpupdate every 6 hours.
     - `\RuleGate\DailyReboot` reboots the host at 03:30.
   - **Interactive session needed.** The workload task needs the lab user to be logged on, so
     log on again after each reboot (or use automatic logon on these lab VMs only).
   - **Activity log.** Every action is logged in UTC to `C:\RuleGate\activity\`.
   - **Preview.** `-DryRun` prints a cycle without running it. `-Uninstall` removes both tasks.
2. **Add the manual part:** at least one RDP administration session between two hosts, and some
   ordinary browsing and office work.
3. **Write down the window in UTC**: for example `2027-01-04T08:00:00Z` to `2027-01-05T08:00:00Z`.
   The window must include at least one reboot and one Defender scan.
4. **When the window is over, collect** on each host:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File C:\RuleGate\lab\collect.ps1 -StartUtc 2027-01-04T08:00:00Z -EndUtc 2027-01-05T08:00:00Z -OutDir C:\RuleGate\out
   ```

   - Exit code 0 is required.
   - Exit code 1 means the window is incomplete: older events were overwritten (the log is too
     small), the log was cleared, or record ids are missing. Find the cause and run the pilot
     again rather than using that export.
5. **Bring the export back.** Copy the `.xml` and its `.collect.json` to `data\raw\` on the
   analysis machine.

## 4. Export and sizing (P2)

```powershell
python -m rulegate export data\raw\<NAME>-sysmon-<start>-<end>.xml data\pilot --key-file D:\keys\campaign.key
```

- **Output.** Exporting to the `data\pilot` folder writes `data\pilot\<host token>.jsonl`.
- **Printout:**
  - the key id, which must equal the one shown by `lab-check`;
  - the file SHA-256, to copy into `datasets\benign\pilot.yaml` in place of
    `fill-in-after-export`;
  - the host token;
  - the time span of the events.
- **No overwrite.** The exporter never replaces an existing file unless `--force` is given.

Then run:

```powershell
python -m rulegate size --pilot datasets\benign\pilot.yaml
```

`size` derives the collection duration D (protocol 6.3). It only counts events: no rule is ever
run on pilot data.

## 5. Keys and privacy

- **One key for the whole campaign.** Tokens are stable only for one key. A new key gives other
  tokens for the same hosts, and deduplication across files breaks. Back the key up outside the
  repository, and never commit it (`*.key` is ignored).
- **Raw files carry real names.** The XML exports, `.collect.json` files and host records hold
  real host names, and sometimes user names.
  - Keep them under `data\`, which Git ignores entirely.
  - Keep them out of folders synchronised to a cloud service.
  - Never package a `--no-pseudonymize` export.
- **Encoding.** `wevtutil qe ... > file` in Windows PowerShell 5.1 writes UTF-16, and the text
  passes through the console code page. The exporter reads UTF-16, but `collect.ps1` avoids the
  console entirely and writes UTF-8.
- **The first manual export is a smoke test.** The 8-event export from one VM showed that the
  chain works. It is not pilot data and goes in no manifest.

## 6. What has been tested

- **Every lab platform:**
  - the scripts parse in Windows PowerShell 5.1 (`tests/test_lab.py`);
  - `workload.ps1 -DryRun` runs and changes nothing.
- **A Windows 11 machine without Sysmon:**
  - `check-host.ps1` produced a valid record and reported the missing Sysmon;
  - `collect.ps1` exported another log, and the export went through `rulegate export`;
  - a window in the future was refused, and an empty old window was flagged as incomplete.
- **Not run yet:** the scheduled workload and the Sysmon configuration loaded by a Sysmon binary.
  The first host of the lab is where they are checked (step 2.3).
