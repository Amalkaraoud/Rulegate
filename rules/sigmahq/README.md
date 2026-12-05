# SigmaHQ reference rules

These rules are **unmodified copies** from the [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma)
repository, `master` branch at commit
[`9688134317a26242bf6e3a1a047e2a4451fcd648`](https://github.com/SigmaHQ/sigma/tree/9688134317a26242bf6e3a1a047e2a4451fcd648),
retrieved on 2026-12-05. RuleGate uses them as a reference baseline: they appear in reports but
never decide the exit code.

| File | Title | Authors | Source | SHA-256 of the copy |
|---|---|---|---|---|
| `proc_access_win_lsass_memdump.yml` | Potential Credential Dumping Activity Via LSASS | Samir Bousseaden, Michael Haag | [link](https://github.com/SigmaHQ/sigma/blob/9688134317a26242bf6e3a1a047e2a4451fcd648/rules/windows/process_access/proc_access_win_lsass_memdump.yml) | `653d00d75ea4d386ba659769e92ba181b080d7838eaef3a8896d64276803da44` |
| `proc_access_win_lsass_susp_access_flag.yml` | Potentially Suspicious GrantedAccess Flags On LSASS | Florian Roth, Roberto Rodriguez, Dimitrios Slamaris, Mark Russinovich, Thomas Patzke, Teymur Kheirkhabarov, Sherif Eldeeb, James Dickenson, Aleksey Potapov, oscd.community | [link](https://github.com/SigmaHQ/sigma/blob/9688134317a26242bf6e3a1a047e2a4451fcd648/rules/windows/process_access/proc_access_win_lsass_susp_access_flag.yml) | `6228b055055394d3349441b794842f7808b1a8082d4046cd2c4f9dc36de4ede2` |

## License

Both rules are distributed under the
[Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md).
As the DRL requires, the authors named in each rule (and above) are credited, and the source of
each rule is linked. The rule files keep their original `author` fields. Any RuleGate report that
shows results for these rules refers back to this attribution.
