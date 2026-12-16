# From RuleGate to a SIEM: conversion and parity (0.4)

RuleGate judges a rule's logic on Sysmon fields with pySigma's SQLite backend (ADR 0004). A SIEM
runs the same rule converted by another backend, on events parsed by its own forwarder, with its
own field names, types and string comparisons. A verdict from RuleGate holds in a SIEM only if
both flag the same events. This page gives the conversion commands and a procedure, with
`tools/siem_parity.py`, to measure that.

**No SIEM has been validated by this project.** Status on 2026-12-16 (unchanged in 0.5):

| Part | Status |
|---|---|
| Conversion to Splunk SPL, Elasticsearch Lucene and ES\|QL with the commands of section 3 | verified: the commands run and their output is shown below |
| `tools/siem_parity.py` (prepare, compare, verdicts) | implemented and tested on fictitious events and on a simulated SIEM |
| Parity on a real Splunk, Elasticsearch or Sentinel | **not done**: needs a lab SIEM (section 4) |
| Microsoft Sentinel / KQL | **blocked**: `pysigma-backend-kusto` 0.4.5 fails to import with pySigma 2.4.0 (`SigmaTransformationError` missing); not converted |

## 1. Why parity matters: a measured example

The exclusion list of the v0.3 rule names `C:\Windows\System32\wbem\WmiPrvSE.exe` and five other
components. Windows logs them as `C:\Windows\system32\wbem\wmiprvse.exe`. Sigma compares strings
case-insensitively, and so does RuleGate. A backend that compares this list case-sensitively
excludes nothing. Measured on the public benign corpus, by running the same rule with the Sigma
`cased` modifier on `SourceImage`:

| Benign split | Events | RuleGate (case-insensitive) | Exclusion list compared case-sensitively | v0.2 rule |
|---|---:|---:|---:|---:|
| dev | 236 | 26 | 120 | 120 |
| test | 7,401 | 6,261 | 6,315 | 6,315 |

In such a SIEM the v0.3 revision brings no reduction at all. None of the 243 benign events that
match the list case-insensitively matches it exactly. The access masks are logged in lower case,
as written in the rule, so they are not affected on this data.

Whether a given SIEM compares this way depends on its field mapping. Inferred, to be checked on
your own index: Elasticsearch `keyword` fields and ES|QL comparisons are case-sensitive by
default (the `ecs_windows_elastic_defend` pipeline exists to target `.caseless` fields), while
Splunk compares field values in a search case-insensitively. The parity test of section 4 settles
it for one installation.

## 2. What else can differ

- **Field names.** The ECS pipeline maps `SourceImage` to `process.executable` but leaves
  `TargetImage`, `GrantedAccess` and `CallTrace` under `winlog.event_data.*` (see the Lucene query
  below). If the index stores a field under another name, the condition on it matches nothing,
  silently. RuleGate adds a missing field as an empty column and reports it; a SIEM does not.
- **Field types.** `event.code` is compared as the string `"10"` in ES|QL. An index that stores it
  as a number may behave differently.
- **Parsing.** A forwarder may drop, truncate or split events (long `CallTrace` values, unusual
  characters). Those events are missing from the SIEM, which hides alerts.
- **Backend coverage.** Each backend supports a different part of Sigma; a rule may fail to
  convert, or convert with a warning.

## 3. Conversion commands

In a separate virtual environment, so that RuleGate's pinned dependencies stay untouched:

```bash
python -m venv siem-venv
siem-venv/bin/pip install "pySigma==2.4.0" "sigma-cli==4.2.0" "pysigma-backend-splunk==3.2.0" \
    "pysigma-backend-elasticsearch==2.2.1" "pysigma-pipeline-sysmon==3.0.0" "pysigma-pipeline-windows==3.0.0"
R=rules/rulegate/lsass_suspicious_access.yml
siem-venv/bin/sigma convert -t splunk -p sysmon -p splunk_windows "$R"
siem-venv/bin/sigma convert -t lucene -p sysmon -p ecs_windows "$R"
siem-venv/bin/sigma convert -t esql   -p sysmon -p ecs_windows "$R"
```

These versions were installed and run on 2026-12-15 (Python 3.13). The installation is not
hash-pinned: pin it with a hashed requirements file before using it in CI. Output for the v0.3
rule (Splunk, then Lucene):

```text
source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10 TargetImage="*\\lsass.exe" (GrantedAccess IN ("0x1010", "0x1410", "0x1438", "0x143a", "0x1038", "0x1fffff")) NOT ((SourceImage IN ("C:\\Windows\\System32\\msiexec.exe", ...)) NOT (CallTrace IN ("*dbgcore.dll*", "*dbghelp.dll*", "*comsvcs.dll*", "*UNKNOWN(*")))

winlog.channel:Microsoft\-Windows\-Sysmon\/Operational AND (event.code:10 AND ((winlog.event_data.TargetImage:*\\lsass.exe AND (winlog.event_data.GrantedAccess:(0x1010 OR ...))) AND (NOT ((process.executable:(C\:\\Windows\\System32\\msiexec.exe OR ...)) AND (NOT (winlog.event_data.CallTrace:(*dbgcore.dll* OR ...)))))))
```

The Splunk query assumes the `WinEventLog:...` source name and field extraction of your add-on;
the Lucene query assumes Winlogbeat 7 or later field names. Check both against your index.

## 4. Parity procedure (lab SIEM only)

Use a lab SIEM with a dedicated index, public data only (the attack and benign files that
RuleGate already uses), and no production or personal machine.

1. **Engine side.** Run the rule on the files you will replay:

   ```bash
   python tools/siem_parity.py prepare rules/rulegate/lsass_suspicious_access.yml FILES... --out parity
   ```

   `parity/expected.json` lists every event by (Computer, EventRecordID) and the events the engine
   flags, with the SHA-256 of the rule and of each file. Prepare one channel at a time: record ids
   are unique per log, so two channels of one host can collide (the tool refuses duplicates).
2. **Convert** the same rule (section 3) and keep the exact query and versions.
3. **Ingest** the original EVTX files through the real forwarder into the dedicated index, with
   your normal parsing. Do not re-encode them as JSON: the point is to test the real chain.
4. **Export the alerts**: run the converted query on that index over the whole time range and
   export the computer name and record id of each result (CSV, JSON lines or a JSON array).
5. **Export what was ingested**: the same two fields for every Sysmon event in the index.
6. **Compare**:

   ```bash
   python tools/siem_parity.py compare parity --alerts alerts.csv --ingested ingested.csv \
       --computer-field winlog.computer_name --record-field winlog.record_id --out parity/report
   ```

   Field names are columns or dotted paths into JSON. With Winlogbeat they are usually
   `winlog.computer_name` and `winlog.record_id`; with the Splunk Windows add-on and XML events,
   usually `Computer` and `EventRecordID` (check your own exports).
7. **Keep the record**: `expected.json`, both exports, `parity.json`, the converted query, the
   backend and pipeline versions, the forwarder version and the index mapping.

Verdicts and exit codes:

| Verdict | Exit | Meaning |
|---|---:|---|
| PASS | 0 | Both flag exactly the same events, and the SIEM holds every replayed event |
| FAIL | 1 | The SIEM flags an event the engine does not, or misses one that it holds and the engine flags |
| INCONCLUSIVE | 3 | No ingested export, events lost at ingestion, or a replay where the engine flags none or all of the events |
| ERROR | 2 | Unreadable or inconsistent input, duplicate keys, or exports holding events outside the replay |

A PASS covers one rule, one data set, one forwarder configuration and one set of versions. A
FAIL lists the keys on each side: look those events up in the SIEM and compare the field values
the query reads with those in the original file. Typical causes are the ones of section 2.

The tool was exercised end to end on the public benign corpus with a simulated case-sensitive
SIEM (the `cased` rule of section 1 standing in for the SIEM): FAIL, 148 events flagged by the
SIEM only, which is exactly the alerts that the exclusion list removes (94 on dev and 54 on test,
docs/research/GAP_ANALYSIS.md).

## 5. Limits

- Parity compares which events are flagged. It says nothing about scheduling, alert grouping,
  suppression or latency in the SIEM.
- Only rules that RuleGate itself evaluates (single-event Sigma rules on Sysmon) can be compared.
- The case-sensitivity statements of section 1 about Elasticsearch and Splunk are inferred from
  their documented defaults, not measured here.
