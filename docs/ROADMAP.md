# Roadmap

Ordered by how much each item would change the reliability of a verdict. Nothing here is
promised; each item has a test that would show it is done.

| # | Item | Why | Done when |
|---|---|---|---|
| 1 | Run the example rule-validation workflow on GitHub | The project CI is green on GitHub (run 49617535321) but the rule gate has only run locally | A demonstration PR whose regression run is red and blocked by a required status check |
| 2 | A validated benign corpus collected under BENIGN_PROTOCOL.md (lab VMs, never a personal machine) | The only route to a false-positive PASS | A corpus of at least 3 hosts and 15,000 eligible events with positive controls passes `lab-check` |
| 3 | More independent held-out clusters | 9 clusters cap the recall lower bound at 0.717 even with every one detected | A fresh held-out set from other labs, unused for tuning, pinned by SHA-256 |
| 4 | On-disk SQLite or streaming queries | A full compare peaks at 1.6 GB | Same results with peak memory under 500 MB |
| 5 | Second behaviour (for example Sysmon EID 1 process creation for T1003.001 tools) | Shows the method generalises beyond one event type | Scenarios, labels and field schema for the new log source, with dev and held-out splits. Study done in 0.4 ([research/SYSMON_EID1_STUDY.md](research/SYSMON_EID1_STUDY.md)): postponed until 19 or more independent clusters of labelled EID 1 evidence exist (5 today) |
| 6 | Fuzzing of the manifest, archive and EVTX parsing paths | Third-party parsers read untrusted input | A fuzzing harness run with no crash on a recorded corpus |
| 7 | Decompressed-size limit for zip members | Residual risk in THREAT_MODEL.md | A test with an oversized member gives ERROR |
