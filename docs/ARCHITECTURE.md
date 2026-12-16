# RuleGate architecture (v0.5)

Author: Amal Karaoud. This page describes how the code is organised and how data moves through
it. The decision rules themselves are in [METHODOLOGY.md](METHODOLOGY.md); the security analysis
is in [THREAT_MODEL.md](THREAT_MODEL.md).

## 1. One run, end to end

```mermaid
sequenceDiagram
    autonumber
    participant CI as GitHub Actions job
    participant CLI as rulegate ci
    participant Git
    participant DS as datasets / corpora
    participant G as gate
    participant E as engine (SQLite)
    participant R as render
    CI->>CLI: ci --base-ref origin/main --plan
    CLI->>Git: git diff --name-status -M base...HEAD
    CLI-->>CI: plan JSON (needs_data true or false)
    CI->>DS: datasets fetch + prepare (only if needs_data)
    CI->>CLI: ci --base-ref origin/main
    CLI->>Git: git show base:rule (baseline text)
    CLI->>G: compare_rules(baseline, candidate)
    G->>G: validity, field allow-list, Sigma status
    G->>DS: load scenarios and benign corpus (SHA-256 checked)
    G->>E: load_events, run_rule(baseline), run_rule(candidate)
    E-->>G: alerting events (by event identity)
    G->>G: checks: rule_status, regression, must_not_alert, fp_increase, context bounds
    G-->>CLI: result dict with verdict
    CLI->>R: Markdown, JSON, HTML, SARIF, summary
    CLI-->>CI: exit code 0, 1, 2 or 3
```

## 2. Modules

All code is in `src/rulegate/` (Python 3.11 or later, `mypy --strict`).

| Layer | Module | Responsibility |
|---|---|---|
| Entry | `cli.py`, `__main__.py` | Argument parsing, commands, Git calls for `ci` and `--baseline-ref`, exit codes, CI summary, `--plan` |
| Decision | `gate.py` | Rule versions, scenario and corpus loading, every check, `compare_rules` and `evaluate_rules` |
| | `verdict.py` | The four verdicts, their order (ERROR > FAIL > INCONCLUSIVE > PASS), exit codes, INCONCLUSIVE policies |
| | `stats.py` | Exact Clopper-Pearson and Poisson bounds, over-dispersion, events needed |
| | `metrics.py` | Criteria matching, scenario scoring, concentration by host and process |
| Engine | `engine.py` | pySigma conversion with the Sysmon pipeline and a channel condition; in-memory SQLite with typed, case-insensitive columns; read-only authorizer; one result per event |
| | `fields.py` | Log-source support and the field allow-list (unknown field = ERROR) |
| Data | `datasets.py` | Manifests, HTTPS download with size limits, SHA-256 verification, JSON-lines reading, split checks |
| | `corpora.py`, `evtxio.py` | Public benign corpora: EVTX archives to prepared JSON lines, host split, review record for `validated_benign` |
| | `benign.py` | Eligibility of benign events, deduplication, denominators, corpus validity |
| Output | `render.py` | Markdown, JSON (versioned schema), standalone HTML with a strict CSP, SARIF 2.1.0, CI summary |
| Safety | `safeio.py` | Size-limited strict UTF-8 reads, YAML without aliases, CRLF normalisation |
| Demo | `demo.py` | Nine synthetic rule changes, one per decision branch |
| v0.2 lab protocol | `evaluate.py`, `report.py`, `export.py`, `lab.py`, `sizing.py`, `testrun.py`, `ablation.py` | The frozen benign-collection protocol: export with HMAC pseudonymisation, host records, pilot sizing, single sealed test run with a hash-chained log, ablations |

Tools outside the package (`tools/`): `pr_demo.py` (local pull-request demonstration),
`branch_protection.py` (ruleset dry run and apply), `mutation_check.py` (targeted mutants),
`benchmark.py`, `benign_breakdown.py`, `event_inventory.py`, `siem_parity.py`.

### Module dependencies

```mermaid
flowchart TD
    cli --> gate
    cli --> render
    cli --> demo
    cli --> datasets
    cli --> corpora
    cli --> labproto["evaluate, export, lab, sizing, testrun, ablation"]
    demo --> gate
    demo --> render
    gate --> engine
    gate --> fields
    gate --> stats
    gate --> metrics
    gate --> verdict
    gate --> datasets
    gate --> corpora
    gate --> benign
    corpora --> evtxio
    corpora --> benign
    corpora --> datasets
    engine --> safeio
    gate --> safeio
    datasets --> safeio
    labproto --> engine
    labproto --> benign
    labproto --> metrics
```

There is no cycle. `gate` is the only module that combines data, engine and statistics; `engine`
knows nothing about verdicts, and `stats` knows nothing about events.

## 3. Data flow

```mermaid
flowchart LR
    M["datasets/attack/*.yaml<br/>datasets/benign/*.yaml"] --> D["datasets.fetch<br/>HTTPS, size limit, SHA-256"]
    D --> C[("data/cache<br/>zip, tar, EVTX")]
    C --> P["corpora.prepare<br/>EVTX to JSON lines<br/>EID 10 to LSASS only<br/>dedup, host split"]
    P --> J[("data/prepared<br/>*.jsonl + pins")]
    C --> S["scenario events<br/>Sysmon channel, EID 10"]
    J --> B["benign corpus<br/>eligible events, hosts, hours"]
    S --> E["engine.load_events<br/>SQLite table logs"]
    B --> E
    R["Sigma rule (YAML)"] --> V["fields + pySigma<br/>SQL queries"]
    V --> E
    E --> A["alerts per scenario and corpus"]
    A --> K["checks and bounds"]
    K --> O["verdict, exit code, reports"]
```

Nothing from a dataset is executed. Zip members are parsed in memory; from a tar archive only the
named regular file is extracted, under a flat name, after size and free-space checks.

## 4. Inside the engine

1. **Load.** `load_events` gives each event a hidden integer identity (`_rulegate_event`), merges
   field names that differ only by case, stores columns whose every value is an integer as
   `INTEGER`, and every other column as `TEXT COLLATE NOCASE`.
2. **Convert.** `make_backend` combines pySigma's Sysmon pipeline (which adds `EventID=10` for
   `process_access`) with RuleGate's channel condition
   (`Channel = 'Microsoft-Windows-Sysmon/Operational'`), then the SQLite backend emits one query
   per item of the rule's `condition`.
3. **Run.** Each query runs under an SQLite authorizer that allows only `SELECT`, reads of the
   `logs` table and functions. A known field absent from the data is added as an all-NULL column
   (so `not` filters keep Sigma's semantics).
4. **Collect.** The union of the queries is taken by event identity, so an event matched by two
   items counts once.

## 5. Decision structure

```mermaid
flowchart TD
    S["compare(baseline, candidate)"] --> VC{"candidate valid?"}
    VC -- no --> ERR["ERROR"]
    VC -- yes --> VB{"baseline status"}
    VB -- invalid / Git error --> ERR
    VB -- absent --> NR{"gate.new_rule"}
    NR -- absolute --> ABS["silence, must_not_alert,<br/>recall, FP rate (gating)"]
    NR -- differential --> DIFF
    VB -- valid --> DIFF["rule_status, regression,<br/>must_not_alert, fp_increase (gating)<br/>recall, FP rate (context)"]
    ABS --> W["worst gating verdict"]
    DIFF --> W
    W --> X["exit code via policy<br/>strict: INCONCLUSIVE = 3"]
```

`rulegate ci` adds three rules around `compare`: a deleted gated rule, or one renamed out of the
rule folder or to a non-rule name, is FAIL; a change to gated rules together with the
configuration or a manifest it names is FAIL; and no change to a gated rule is PASS with
"nothing to gate".

## 6. Trust boundaries

| Boundary | Untrusted side | Control |
|---|---|---|
| Pull request to runner | rules, configuration, manifests, workflow | read-only token, `pull_request` trigger, gate-input rule, ruleset and review |
| Internet to cache | archives and EVTX files | HTTPS, size limits, SHA-256 pins, no execution |
| Rule to SQLite | generated SQL | quoted identifiers, bound values, read-only authorizer |
| Result to browser | rule titles and paths in reports | escaping, CSP `default-src 'none'`, single file |
| Lab export to Git | host and user names | keyed HMAC pseudonymisation, key outside Git |

## 7. Physical deployment

RuleGate is a Python package with a console script. In CI it runs as a composite action
(`action.yml`) on a GitHub-hosted Ubuntu runner: it installs hash-pinned dependencies in a
virtual environment, plans, optionally downloads and prepares the data (cached between runs by
`actions/cache` in `.github/workflows/rulegate.yml`), gates, and uploads the reports as an
artifact. Locally it runs the same commands on Linux, macOS or Windows.

## 8. Known architectural trade-offs

- **In-memory SQLite** is simple and deterministic but peaks at about 1.6 GB on the full public
  data; on-disk tables or streaming would be needed for corpora of millions of events.
- **One rule at a time in `ci`**: data is reloaded for each changed rule (about 15 s each).
- **The v0.2 lab protocol modules** (`evaluate`, `testrun`, ...) predate the gate. They share the
  engine and the bounds but keep their own reports; merging them into the gate is future work.
