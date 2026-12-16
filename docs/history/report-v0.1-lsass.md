# RuleGate report: T1003.001 LSASS memory access (Sysmon EID 10)

- RuleGate 0.1.0, generated 2026-12-05T23:27:04Z
- Thresholds: recall >= 85%, FP <= 2 per 10k benign events, benign corpus >= 15000 events
- Recall = scenarios where the rule alerts on at least one *expected* event / applicable scenarios. Alerts on other events of an attack file are not true positives.
- Gating rules (`rules/rulegate/`) decide the exit code; reference rules (`rules/sigmahq/`) never block.

## Public attack datasets (public_attack)

| Rule | Role | Recall | Recall status | FP status |
| --- | --- | --- | --- | --- |
| rules/rulegate/lsass_suspicious_access.yml | gating | 3/3 (100.0%) | PASS | INCONCLUSIVE (no benign corpus) |
| rules/sigmahq/proc_access_win_lsass_memdump.yml | reference | 2/3 (66.7%) | FAIL | INCONCLUSIVE (no benign corpus) |
| rules/sigmahq/proc_access_win_lsass_susp_access_flag.yml | reference | 0/3 (0.0%) | FAIL | INCONCLUSIVE (no benign corpus) |

### Per-scenario detail

| Rule | otrf-empire-mimikatz-logonpasswords | otrf-cmd-lsass-dumpert-syscalls | otrf-rdp-taskmanager-lsass-dump |
| --- | --- | --- | --- |
| rules/rulegate/lsass_suspicious_access.yml | detected (1 expected / 1 alerts) | detected (2 expected / 2 alerts) | detected (2 expected / 3 alerts) |
| rules/sigmahq/proc_access_win_lsass_memdump.yml | missed (0 expected / 0 alerts) | detected (2 expected / 2 alerts) | detected (2 expected / 2 alerts) |
| rules/sigmahq/proc_access_win_lsass_susp_access_flag.yml | missed (0 expected / 0 alerts) | missed (0 expected / 0 alerts) | missed (0 expected / 0 alerts) |

## Datasets

| Scenario | Source type | Events | Source | Author | License | SHA-256 |
| --- | --- | --- | --- | --- | --- | --- |
| otrf-empire-mimikatz-logonpasswords | public_attack | 6026 | OTRF Security-Datasets | Roberto Rodriguez (@Cyb3rWard0g) | MIT | bb4c057b62d781be... |
| otrf-cmd-lsass-dumpert-syscalls | public_attack | 118 | OTRF Security-Datasets | Roberto Rodriguez (@Cyb3rWard0g) | MIT | a28dbf708685a80e... |
| otrf-rdp-taskmanager-lsass-dump | public_attack | 5489 | OTRF Security-Datasets | Roberto Rodriguez (@Cyb3rWard0g) | MIT | a7761e64c891162e... |

**Gate: PASS** (exit code 0)
