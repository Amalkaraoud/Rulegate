# Benign corpus protocol (v0.2)

This protocol defines how RuleGate builds a benign corpus, measures false positives (FP) per
rule for T1003.001 (LSASS access, Sysmon EID 10), and checks how overly broad conditions
add noise. It was written as an extension of the v0.1 method ([history/METHOD-v0.1.md](history/METHOD-v0.1.md)); recall on `public_attack` data is unchanged.

Status: the v0.2 tooling is implemented, including the dev-only ablations, the test-run log and
the lab scripts with their P0 gate (section 9). **The 24 h pilot has not been run yet**: it
needs the lab hosts described in section 3, set up as in [lab/README.md](../lab/README.md).
Until a benign test corpus exists, every rule reports `INCONCLUSIVE (no benign corpus)`.

## 1. Decisions fixed for v0.2

| Topic | Decision |
|---|---|
| FP verdict | Observed rate on a valid test corpus of at least 15,000 eligible events: **PASS** if <= 2 per 10,000, **FAIL** if > 2 per 10,000 |
| Exit code | A gating rule (`rules/rulegate/`) with FP **FAIL** makes `evaluate` exit 1, as recall FAIL already does |
| INCONCLUSIVE | Shown in the report, does **not** block in v0.2 |
| SigmaHQ rules | Informative only, never block |
| Denominator | **The same for every rule compared** (section 4) |
| Poisson bounds, concentration | Reported as indicators; they never change the verdict |

## 2. Phases

```
P0 provision -> P1 24 h pilot -> P2 sizing -> P3 collection -> P4 tuning on dev -> P5 freeze -> P6 single test run
```

The dev/test split is fixed in P0, before any data exists. The test part stays sealed until P6.

## 3. Environment and split (P0)

- **Hosts.** At least 4 freshly installed Windows hosts (for example 3 workstations and 1 server),
  assigned **by host** to `dev` (at least 2) or `test` (at least 2) before the pilot. Splitting by
  host avoids having correlated events from one machine on both sides.
- **Sysmon.** Same version and configuration on every host, both pinned by SHA-256. The
  configuration logs EID 10 for `TargetImage` ending in `\lsass.exe` with **no `GrantedAccess`
  filter**, and logs EID 10 for no other target. A filtered configuration would make
  "0 alerts" meaningless.
- **Workload.** A versioned activity script pinned by commit runs on every host:
  - browsing and office work, Windows Update, Defender scans, reboots;
  - RDP administration sessions;
  - normal use of Task Manager and Process Explorer, which open LSASS legitimately;
  - scheduled tasks and backup.
- **Security products.** Record every security product on each host (Defender, EDR); these
  are often the main LSASS accessors.
- **No offensive tooling** on these hosts, at any time.

**Tooling** ([lab/README.md](../lab/README.md) gives the step-by-step procedure):

- `lab/sysmon/rulegate-lsass.xml` is the pinned configuration. It logs event 10 for
  `\lsass.exe` with no `GrantedAccess` filter and switches every other event type off, so
  exports hold no command lines, DNS queries or file names. A test checks its content and its
  pinned SHA-256.
- `lab/workload.ps1` is the activity script: an hourly cycle in random order (Task Manager,
  Process Explorer, administration queries, Notepad, Edge, robocopy backup), a Defender quick
  scan, a Windows Update search and gpupdate every 6 hours, and a daily reboot. Each action is
  logged in UTC. RDP sessions are done by hand.
- `lab/check-host.ps1` records each host: the split chosen for it, Sysmon version and binary
  hash, the active rules and their fingerprint, log size, OS build and security products. It
  changes nothing.
- `python -m rulegate lab-check <records> --key-file <key> --write-pilot <pilot.yaml>` is the
  P0 gate. It requires:
  - at least 4 hosts, at least 2 per split;
  - distinct host names, since clones with one name would merge on (`Computer`,
    `EventRecordID`);
  - the same Sysmon version, binary, configuration file and active rules on every host;
  - no failed host check.

  It shows keyed host tokens only, and writes the pilot manifest with the split fixed and the
  file hashes left to fill. That manifest is committed before the pilot.

## 4. Common denominator

### 4.1 Definition

For a given test corpus, **N** is the number of events that satisfy **all** of the following.
N is computed once and used for every rule, gating or reference.

1. The event belongs to the **test** part: a test host, inside the declared UTC collection
   window, and not in a discarded session (section 6.3).
2. `EventID = 10`, stored as an integer.
3. `Channel = Microsoft-Windows-Sysmon/Operational`.
4. `TargetImage` ends with `\lsass.exe` (case-insensitive).
5. **Base fields are valid:**
   - `SourceImage` and `TargetImage` are non-empty;
   - `GrantedAccess` matches `^0x[0-9a-fA-F]+$`;
   - `Computer` and `EventRecordID` are present.
6. **No duplicates.** Only one event is kept per (`Computer`, `EventRecordID`).

Fields a particular rule uses, such as `CallTrace` or `SourceUser`, are **not** base fields. An
event where they are missing stays in N.

### 4.2 Numerator

**A(rule)** is the number of events **in N** on which the rule alerts. Rule-specific conditions
and filters (`filter_*`, `CallTrace`, `SourceUser`, ...) only reduce A; they never change N.
Alerts on events outside N are counted separately as "alerts outside the denominator" and do
not enter the rate.

```
rate(rule) = A(rule) x 10,000 / N
```

Because every rule shares N, the rates of the gating rule and the SigmaHQ references can be
compared directly.

### 4.3 Reported exclusions

The report lists how many events were removed at each step of 4.1: other EventIDs, other
channels, non-LSASS targets, invalid base fields, duplicates, outside the window, discarded
sessions, dev events.

## 5. Verdict (option A)

| Situation | FP status | Blocks in v0.2? |
|---|---|---|
| No `benign_lab` corpus | `INCONCLUSIVE (no benign corpus)` | no |
| Corpus invalid (section 6.2) | `INCONCLUSIVE (invalid corpus: <reason>)` | no |
| N < 15,000 | `INCONCLUSIVE (N=<N> < 15000)` | no |
| N >= 15,000 and rate <= 2 per 10k | `PASS` | no |
| N >= 15,000 and rate > 2 per 10k | `FAIL` | **yes, for gating rules** |

In practice, PASS means A <= floor(2N / 10,000): A <= 3 at N = 15,000 and A <= 4 at N = 20,000.

### 5.1 Poisson bounds (indicators)

The report shows one-sided 95% Poisson bounds on the rate. They come from exact computation in
pure Python, and they do not change the verdict.

| A | 0 | 1 | 2 | 3 | 4 | 5 | 10 |
|---|---|---|---|---|---|---|---|
| upper bound U(A) | 3.00 | 4.74 | 6.30 | 7.75 | 9.15 | 10.51 | 16.96 |
| lower bound L(A) | 0 | 0.05 | 0.36 | 0.82 | 1.37 | 1.97 | 5.43 |
| U(A) per 10k at N = 15,000 | 2.00 | 3.16 | 4.20 | 5.17 | 6.10 | 7.01 | 11.31 |

The bound per 10k is U(A) x 10,000 / N. Option A accepts some PASS results whose upper bound is
above the threshold. For example, A = 3 at N = 15,000 gives PASS, while the upper bound is
5.17 per 10k. The indicator makes this visible next to every verdict.

### 5.2 Concentration (indicators)

For each rule, the report shows how the A matches are distributed:

- the share of A per host (pseudonymised) and per `SourceImage`, top 5 each;
- the share of A per (`SourceImage`, `GrantedAccess`) pair;
- the label **`concentrated`** when one host or one process accounts for more than 50% of A.

Poisson bounds assume independent events, while one agent opening LSASS in a loop produces
bursts. The concentration label shows when a verdict rests on a single source.

## 6. Pilot, sizing and collection (P1 to P3)

### 6.1 The 24 h pilot (P1)

1. Run the final configuration and workload on every host for 24 h, including at least one
   reboot and one Defender scan.
2. Collect the exact UTC window on each host with `lab/collect.ps1`, which refuses a window
   that has not ended. It flags an incomplete export when the log no longer reaches back to the
   window start or record ids are missing. Then export each host with the versioned exporter
   (section 8) into `data/pilot/`, apply the definition in 4.1 to each host, and fill in the
   file hashes of the pilot manifest. `size` counts only the events named after the host
   itself. Events named after another host are reported and not counted: a clone keeps the
   Sysmon history of its source, under the source's name and record ids.
3. Compute per host:
   - eligible events per 24 h (r_h);
   - the share of invalid base fields;
   - the distribution of `GrantedAccess` values.
4. **Run no rule on the pilot data of test hosts.** For test hosts only the counts above are
   computed, and that pilot data is then set aside. Pilot data of dev hosts may join dev.

### 6.2 Validity checks

The corpus, and already the pilot, is **invalid** if any of these holds:

- more than 1% of EID 10 LSASS events have invalid base fields;
- the positive control is absent: no legitimate LSASS access by expected processes (Defender,
  `svchost.exe`, `taskmgr.exe` during the scripted session). This would mean the configuration
  does not capture these accesses;
- a single host provides more than 50% of the test denominator;
- the collection lasted less than 7 days.

An invalid pilot means fixing the configuration or the host mix and running the pilot again.

### 6.3 Sizing (P2)

With R_test = Σ r_h over test hosts and R_dev = Σ r_h over dev hosts:

```
D = max(7, ceil(1.2 x 15,000 / min(R_test, R_dev)))   days
```

The 1.2 factor is a margin for exclusions and day-to-day variation. Requiring
`min(R_test, R_dev)` gives dev enough events for meaningful ablations too. If D exceeds 30 days,
add test or dev hosts rather than extending indefinitely, and record that decision.

### 6.4 Collection (P3)

- **Stopping rule.** Collection stops when N_test >= 15,000 **and** D days have passed,
  judged on the count of eligible events only. It never depends on rule results, because
  stopping on results would bias the FP rate.
- **Contamination.** Run the attack reference rules and a list of known indicators over the
  corpus. If an attack is confirmed by independent evidence, discard the **whole capture
  session**, never individual events. Otherwise unwanted FP could be removed by calling them
  malicious after the fact.

## 7. Tuning on dev, single test run (P4 to P6)

### 7.1 Ablations, on dev only (P4)

```
python -m rulegate ablate --manifest datasets/benign/manifest.dev.yaml --report <path>.md
```

- **Dev only.** The manifest must hold dev datasets only. A test entry is refused before any
  file is opened, so the test part is never read during tuning. Keep dev and test datasets in
  two manifest files for this reason.
- **Variants in memory.** Rule variants are built from the rule YAML and converted directly;
  they are never written under `rules/`.
- **No gating.** Results go to a separate "Ablation" report and never affect any exit code: the
  command exits 0, or 2 on an input error.
- **Dev denominator.** All rates use the definition in 4.1 applied to the dev datasets
  (duplicates, foreign channel, non-LSASS target and invalid events excluded).

1. **Per value.** For each value of a list in a selection (for example the six `GrantedAccess`
   values), the variant keeping only that value:
   - dev matches and rate per 10k;
   - attack scenarios detected **only** through that value, that is detected by the full rule
     but not by the leave-one-out variant.

   For example, `0x1010` is the only value that detects the Empire scenario (checked by a test
   on the OTRF data).
2. **Leave one out.** For each value, the variant without it: recall on `public_attack` and
   dev rate.
3. **Per filter.** For each negated `filter*` block (as in SigmaHQ rules), one variant with that
   block disabled, to show how much noise it removes and what it costs in recall.
4. **Top noise.** The 10 most frequent (`SourceImage`, `GrantedAccess`, first `CallTrace`
   module) tuples among the dev matches of the full rule.

Exclusions are chosen from this dev evidence only.

### 7.2 Freeze (P5)

The tuned rule is committed (signed) and its file hash recorded. Recall on `public_attack` is
re-run, and the recall gate must still pass.

### 7.3 Single test run (P6)

```
python -m rulegate test-run --report <path>.md     # the single evaluation
python -m rulegate test-log                        # list runs and their status
```

The frozen rules are evaluated on the test part **once**, and the run is recorded in the
test-run log (`testrun.log` in `rulegate.yaml`, by default `reports/testrun-log.jsonl`).

- **Refusals.** Before any measurement, and without writing to the log, the run is refused if:
  - a rule file is not committed as-is (modified, staged or untracked);
  - no benign test dataset is configured;
  - the test corpus already has a final verdict (it is spent);
  - the test corpus was opened by an earlier aborted or interrupted run with other rule files
    or settings.
- **Records.** Each run has a `run_id`.
  - `started` is written and forced to disk before the measurement. It holds the HEAD commit,
    each rule's file SHA-256 and last commit, the corpus fingerprint (SHA-256 over the test
    dataset ids, file hashes, windows and discarded flags), the configuration fingerprint
    (thresholds, denominator and validity settings, defaults applied), the attack dataset
    hashes, and `retry_of` when the run retries an interrupted one.
  - `completed` follows the measurement: eligible events N, corpus validity, exclusion counts,
    per-rule recall and FP results, and the exit code.
  - `aborted` replaces it when the run fails with an exception or Ctrl+C; only the exception
    type is recorded.
- **Status.** Only a run with `completed` has a **final** verdict. `aborted (no verdict)` means
  the run failed; `interrupted (no verdict)` means only `started` exists, because the process
  was killed. Results are shown only after `completed` is on disk.
- **Retry.** After an aborted or interrupted run, the same test corpus can be evaluated again
  only with the same rule files, settings and RuleGate version, and only once the log, with the
  interrupted run's `started` record, is committed in Git (v0.3.1). The new run records
  `retry_of`.
- **Integrity.** Each record holds the SHA-256 of the previous line. An edited record or a
  record removed from the middle breaks the chain, and RuleGate refuses to read or extend a
  broken log or one that ends with a partial line. The log holds no event content and no
  absolute local path.
- **Anchoring to Git (v0.3.1).** A hash chain cannot show that its *last* records were removed:
  dropping the `completed` record turns a final run into an interrupted one. When the log is
  tracked in Git, the version committed at HEAD must be a prefix of the file, otherwise every
  new run and `test-log` stop with an error. Commit the log right after each run (`test-run`
  reminds you); `test-log` says whether the log is tracked. Records not yet committed remain
  removable without trace: this is a limit of any file kept on the same machine.
- **One run at a time (v0.3.1).** A run creates `<log>.lock` exclusively before the seal check
  and removes it after its last record, so two runs started together cannot both pass the seal.
  A lock left by a killed process is never removed automatically: check the log with
  `test-log`, then delete the lock file.
- If the rule is changed after a test result has been seen, that test part is **spent**. A
  new verdict needs a fresh test collection (new period or new hosts).

## 8. Reproducibility and privacy

- **Manifests.** `datasets/benign/manifest.dev.yaml` and `manifest.test.yaml` (see
  `manifest.example.yaml`) use `source_type: benign_lab` and record:
  - file SHA-256, Sysmon version and configuration SHA-256, OS builds;
  - workload script commit, exporter commit;
  - UTC window, host-to-split assignment (pseudonymised);
  - security products per host.

  Benign data is never committed.
- **Exporter.** `python -m rulegate export <input.xml> <output.jsonl> --key-file <key>`
  turns the Sysmon log into one JSON event per line in the same format as the OTRF data
  (integer `EventID` and `EventRecordID`, `Channel` and `Computer` present).
  - The input is the XML written on each host by `lab/collect.ps1` (UTF-8), or by
    `wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml > sysmon.xml`. UTF-16 input, which
    `>` writes in Windows PowerShell 5.1, is also read. Binary `.evtx` is not read, because that
    would need an extra dependency.
  - XML with a DTD or entity declarations is refused.
  - Output is written atomically: nothing is left behind on error.
  - An existing output file is never replaced unless `--force` is given.
  - When the output is a folder, the file is named `<host token>.jsonl`. This needs
    pseudonymisation and a single host per input.
  - It prints:
    - the output SHA-256, for the manifest;
    - the host tokens and the time span of the events;
    - a **key id**, a short check value of the key. Equal ids across all exports and
      `lab-check` show that one key was used, so the tokens are stable.
- **Pseudonymisation** before hashing, on by default. The key comes from `--key-file` or
  `RULEGATE_PSEUDO_KEY`, is kept outside Git (`*.key` is ignored), and is required unless
  `--no-pseudonymize` is passed for local debugging. A key file is decoded first when it has a
  BOM (UTF-8 or UTF-16), so the same key text gives the same tokens in any encoding. All local
  data (raw exports, host records, pilot and benign files) lives under `data/`, which Git
  ignores entirely.
  - Host names, user and domain names, user profile folder names (the folder under `Users`) and
    account SIDs (`S-1-5-21-...`) are replaced with keyed HMAC-SHA256 tokens. The tokens are
    stable for one key, so deduplication on (`Computer`, `EventRecordID`) still works.
  - The export makes three passes:
    1. it learns every private identifier in the file;
    2. it replaces them in their own fields and, as whole names, in every free-text field
       (for example a user name inside a `CommandLine`);
    3. it refuses to write the output if any learned identifier remains, or if an independent
       check by shape finds one (v0.3.1): a host field that is not a token, an account field that
       is neither a kept system account nor tokens, an account SID or a user profile folder
       that is not a token. The error names the fields, never the values.
  - Well-known system accounts and SIDs are **not** pseudonymised. Otherwise filters such as
    `SourceUser|contains: 'AUTHORI'` would stop working and create false FP. A test runs the
    SigmaHQ memdump rule before and after pseudonymisation and expects the same alerts.
    - System domains are recognised by **exact name** (v0.3.1): `NT AUTHORITY` and its French,
      German, Spanish, Portuguese and Italian forms (`AUTORITE NT`, `AUTORITÉ NT`,
      `NT-AUTORITÄT`, `AUTORIDAD NT`, `AUTORIDADE NT`, `AUTORITÀ NT`), `NT SERVICE`, `BUILTIN`,
      `Window Manager`, `Font Driver Host`; the names `SYSTEM`, `LOCAL SERVICE`,
      `NETWORK SERVICE`; SIDs other than `S-1-5-21-...` and `S-1-12-1-...`.
    - v0.3.0 used a substring test, so any domain containing `AUTHORI` or `AUTORI` (for example
      a company domain `AUTORITECH`) was kept in clear with its user names.
    - `IIS APPPOOL\<pool>` keeps its domain but the pool name, chosen by people (often a site or
      customer name), is pseudonymised.
    - A localised system domain missing from the list is pseudonymised (privacy first). Rules
      that filter on it then see a token: this can add alerts, never hide one.
    - When a private domain contains `AUTHORI` or `AUTORI`, the SigmaHQ filter skips its events
      in raw data but not once pseudonymised. `export` counts these accounts and warns, because
      false positives measured on that export can then be higher than on the raw data.
  - Microsoft Entra ID account SIDs (`S-1-12-1-...`) are pseudonymised like domain SIDs
    (v0.3.1).
  - **Residual risk.** Free text can hold personal data that is not an account, host or
    profile name (for example a document title in a command line), and an account written in
    free text without appearing in an account field (for example `runas /user:CORP\x` alone)
    is not learned. User principal names (`user@domain`) in free text, the legacy
    `Documents and Settings` profile path and profile paths written with `/` are not
    recognised. Review a sample of each export before sharing it beyond the lab.

## 9. v0.2 tooling

| Item | Status |
|---|---|
| Option A verdict, invalid-corpus status (`metrics.py`) | done |
| Exact Poisson bounds and match concentration, as indicators | done |
| Common denominator and exclusion counts (`benign.py`) | done |
| Exit code: recall FAIL or FP FAIL of a gating rule gives 1 | done |
| Pilot sizing command (`rulegate size`) | done |
| Exporter and pseudonymiser (`rulegate export`) | done |
| Ablation module, limited to dev (`rulegate ablate`) | done |
| Test-run log for the single test evaluation (`rulegate test-run`, `test-log`) | done |
| Exporter hardening: no overwrite without `--force`, UTF-16 input, output named after the host token, key id | done |
| Lab Sysmon configuration and host scripts (`lab/`) | done; parsed and partly run on Windows 11, not yet on a Sysmon host |
| P0 gate and pilot manifest (`rulegate lab-check`) | done |
| 24 h pilot on lab hosts | to do (needs the lab) |

Tests cover, on synthetic fixtures:

- the same N for every rule, while a rule filter lowers A but not N;
- exclusion from N of duplicates, foreign channel, non-LSASS target, invalid base fields,
  out-of-window events, dev data and discarded sessions;
- N = 14,999 gives INCONCLUSIVE; N = 15,000 with A = 3 gives PASS (exactly 2 per 10k) and
  with A = 4 gives FAIL;
- FP FAIL gives exit 1 on a gating rule and 0 on a reference rule; INCONCLUSIVE gives exit 0;
- each corpus validity check;
- sizing: D from pilot rates, an undetermined D naming the group when R_dev or R_test is 0,
  the bounds of 7 and 30 days, and no rule ever run on pilot data; events named after another
  host (a clone's inherited history) are reported and not counted;
- the exporter and pseudonymiser, including the system accounts kept;
- the exporter hardening:
  - an existing file is never replaced, which would have prevented a non-pseudonymised re-export
    from overwriting a pseudonymised one;
  - UTF-16 input with and without BOM is read, and an unknown encoding is reported;
  - an output folder gives `<host token>.jsonl`, for one pseudonymised host only;
  - SHA-256, host tokens, time span and key id are reported;
  - the same key text gives the same key in any key-file encoding;
- the lab files:
  - the Sysmon configuration content (event 10 on `\lsass.exe`, no `GrantedAccess`, every other
    type off) and its pinned SHA-256, with no line-ending conversion;
  - the scripts are ASCII, parse in Windows PowerShell 5.1 and name no offensive tool;
  - the workload dry run changes nothing;
- the P0 gate:
  - too few hosts or hosts per split, a shared host name, and a Sysmon version, binary,
    configuration or rule fingerprint that differs or is unknown all block;
  - a failed host check blocks and names the host;
  - a shared machine SID or a missing security product only warns;
  - reports and the pilot manifest hold tokens only;
  - `size` refuses the manifest until its hashes are filled in;
  - the manifest is never replaced;
- the test-run log:
  - rule commit and hashes, corpus and configuration fingerprints, N, per-rule results and
    exit code recorded;
  - `started` already on disk when the measurement begins;
  - aborted (exception, Ctrl+C) and interrupted (killed) runs kept distinct from a final verdict;
  - a spent corpus refused, and a retry allowed only with the same rules and settings;
  - an uncommitted rule (modified or untracked) refused before any measurement, with no log
    entry;
  - an edited record or a partial last line detected;
- the ablations:
  - test entries refused before any file is opened;
  - per value, leave one out, per filter and top noise on the dev denominator;
  - variants never written to the rule folders, and exit code 0.

Mutation tests (each change applied to a fresh copy of the code) confirmed that a dedicated
test fails for each of these guards: reuse of a spent corpus, missing `aborted` record,
uncommitted rule accepted, hash chain not checked, `started` written after the measurement,
test entries accepted or refused only after a file was read, leave-one-out or filter variants
that change nothing.
