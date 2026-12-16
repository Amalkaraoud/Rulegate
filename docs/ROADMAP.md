# Future work

Author: Amal Karaoud. RuleGate 0.5.0 is the final version of this project as a personal research
prototype. Nothing below is promised. Items are ordered by how much each would change the
reliability of a verdict, and each has a test that would show it is done.

| # | Item | Why | Done when |
|---|---|---|---|
| 1 | A validated benign corpus collected under [BENIGN_PROTOCOL.md](BENIGN_PROTOCOL.md) and reviewed under [BENIGN_CORPUS_PROTOCOL.md](BENIGN_CORPUS_PROTOCOL.md), on lab virtual machines, never a personal machine | The only route to a false-positive PASS | A corpus of at least 3 hosts and 15,000 eligible events with positive controls passes `lab-check` and carries a review record |
| 2 | More independent held-out clusters | 9 clusters cap the recall evidence; about 19 clusters with no miss are needed for a lower bound of 0.85 | A fresh held-out set from other labs, unused for tuning, pinned by SHA-256 |
| 3 | SIEM parity on a real installation (Splunk, Elastic or Microsoft Sentinel) | SQLite simulates Sigma, not a SIEM; case sensitivity can change results ([SIEM_ADAPTERS.md](SIEM_ADAPTERS.md)) | `tools/siem_parity.py` reports parity on the public data from a real SIEM export |
| 4 | An exact cluster-aware recall interval (for example beta-binomial) | The cluster bound is a conservative heuristic (METHODOLOGY §4.3) | Validated against simulation once enough clusters exist to estimate the correlation |
| 5 | A second behaviour, such as Sysmon EID 1 for T1003.001 tools | Shows the method generalises beyond one event type | Postponed by [research/SYSMON_EID1_STUDY.md](research/SYSMON_EID1_STUDY.md) until 19 or more independent clusters of labelled EID 1 evidence exist (5 today) |
| 6 | On-disk SQLite or streaming queries | A full compare peaks at 1.6 GB | Same results with peak memory under 500 MB |
| 7 | Fuzzing of the manifest, archive and EVTX parsing paths | Third-party parsers read untrusted input | A fuzzing harness run with no crash on a recorded corpus |
| 8 | Decompressed-size limit for zip members | Residual risk in [THREAT_MODEL.md](THREAT_MODEL.md) | A test with an oversized member gives ERROR |
| 9 | Code-owner review of `.github/`, `src/`, `action.yml` and the gate inputs | Needs a second maintainer (GitHub does not let authors approve their own pull requests) | CODEOWNERS file and `require_code_owner_review` in the ruleset |
| 10 | Correction for many rules evaluated at once | Each rule is decided at 95 % one-sided | A documented family-wise or false-discovery policy in METHODOLOGY |
| 11 | Merge the v0.2 lab-protocol commands into the gate's reporting | Two report formats coexist (ARCHITECTURE §8) | One report schema for every measuring command |
