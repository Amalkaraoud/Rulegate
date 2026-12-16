# Sigma rules

| Folder | Role | Gated? |
|---|---|---|
| `rulegate/` | Rules maintained in this repository and judged on every pull request | Yes (`rules.gating` in `rulegate.yaml`) |
| `sigmahq/` | Unmodified SigmaHQ copies used as a reference in reports ([attribution](sigmahq/README.md)) | No |

## The gated rule: `rulegate/lsass_suspicious_access.yml`

It detects a process opening LSASS (`TargetImage` ending in `\lsass.exe`) with an access mask
typical of credential dumping, from Sysmon Event ID 10 (`process_access`):

```yaml
detection:
    selection:
        TargetImage|endswith: '\lsass.exe'
        GrantedAccess:
            - '0x1010'      # PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION
            - '0x1410'      # + PROCESS_QUERY_INFORMATION
            - '0x1438'
            - '0x143a'
            - '0x1038'
            - '0x1fffff'    # PROCESS_ALL_ACCESS
    filter_windows_component:
        SourceImage:        # exact paths of Windows components that open LSASS normally
            - 'C:\Windows\System32\msiexec.exe'
            - ...
    dump_evidence:
        CallTrace|contains: ['dbgcore.dll', 'dbghelp.dll', 'comsvcs.dll', 'UNKNOWN(']
    condition: selection and not (filter_windows_component and not dump_evidence)
```

Reading the condition: alert on the selection, except when the source is one of the listed
Windows components **and** the call stack shows no dump library or unknown code. Code injected
into a trusted component (an `UNKNOWN(` frame) still alerts. The exclusion is by exact path in
protected folders only; updaters running from user-writable folders are not excluded, because a
name there is easy to imitate.

What it misses, measured: PPLdump (`0x1000`), and any dumper whose access mask is not in the
list. What it is noisy on: tools that legitimately ask for `PROCESS_ALL_ACCESS`, such as Process
Explorer and some antivirus installers ([../docs/research/GAP_ANALYSIS.md](../docs/research/GAP_ANALYSIS.md)).

## Writing a new gated rule

1. Use the `process_access` log source (`product: windows`, `category: process_access`); RuleGate
   rejects unknown fields for it (`rulegate validate rules/rulegate`).
2. Add labelled scenarios for what it should detect to the attack manifests under `datasets/`,
   in a separate pull request **before** the rule (a change that edits a rule and a manifest
   together fails: docs/METHODOLOGY.md §2.1, "Gate inputs").
3. Tune with `rulegate evaluate --dev` only.
4. Open the pull request: under `gate.new_rule: absolute` the rule is judged on its own evidence.
   On today's public data a new rule is INCONCLUSIVE at best (no validated benign corpus), and
   FAIL if it is silent on every applicable scenario.

## Small examples and the verdict they get

The synthetic project written by `rulegate demo` holds one file per case in `rules/`. For example,
`field-name-typo.yml` misspells `GrantedAccess` as `GrantedAcess` and gets ERROR, and
`retire-by-status.yml` keeps the logic but sets `status: deprecated` and gets FAIL. Run
`rulegate demo --out demo` and open `demo/rules/` and `demo/reports/` side by side.
