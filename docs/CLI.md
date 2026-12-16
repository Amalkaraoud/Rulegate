# RuleGate command line (v0.5)

Every command reads `rulegate.yaml` from the current folder unless `--config PATH` is given
before the command name. Paths inside the configuration are relative to the folder you run
RuleGate from. `rulegate --help` and `rulegate COMMAND --help` print the same options as below.

```
rulegate [--config CONFIG] COMMAND [options]
rulegate --version
python -m rulegate ...        # same thing without the console script
```

## Exit codes

| Code | Verdict | Commands |
|---:|---|---|
| 0 | PASS | evaluate, compare, ci; success for the other commands |
| 1 | FAIL | evaluate, compare, ci |
| 2 | ERROR | any command: invalid input, unknown field, altered dataset, Git error, unexpected exception; `demo` when a case misses its expected verdict |
| 3 | INCONCLUSIVE | evaluate, compare, ci with `--inconclusive-policy strict` (default) |
| 130 | interrupted | any command stopped with Ctrl+C |

When several rules or checks are combined, the worst outcome wins in the order
PASS < INCONCLUSIVE < FAIL < ERROR. An error is never reported as PASS.

`--inconclusive-policy` changes only the exit code of an INCONCLUSIVE result: `strict` exits 3,
`fail` exits 1, `warn` exits 0. The verdict printed and written in the reports stays
INCONCLUSIVE. The default comes from `gate.inconclusive_policy` in the configuration.

## Measuring commands

### `compare`: the differential gate for one rule

```
rulegate compare --candidate NEW.yml (--baseline OLD.yml | --baseline-ref REV) [--repo DIR]
                 [--dev] [--inconclusive-policy strict|fail|warn]
                 [--report-dir DIR] [--format md,json,html,sarif,summary] [--json] [--github-summary]
```

Runs the baseline and the candidate on the same scenarios and benign data. Gating checks: rule
validity, the rule still in service (FAIL when the candidate sets Sigma `status: deprecated` or
`unsupported` and the baseline did not; v0.5), scenarios lost (FAIL if more than
`gate.regression.max_lost`), new alerts on labelled `must_not_alert` events, new alerts on
benign data. New benign alerts above `gate.fp.max_new_alerts` are FAIL when their rate alone,
on its exact lower bound widened by over-dispersion across hosts, exceeds
`gate.fp.budget_per_10k`, and INCONCLUSIVE (review them) otherwise (v0.5; 0.4: always
INCONCLUSIVE). Recall and false-positive bounds of the
candidate are reported as context. `--baseline-ref` reads the baseline from Git at the
candidate's path; a revision that is empty or starts with `-` is refused.

The baseline has one of three statuses, recorded as `baseline_status` in the JSON report:

| Baseline status | Meaning | Result |
|---|---|---|
| `valid` | the baseline parses, converts and uses known fields | differential checks |
| `absent` | the path does not exist in that revision (a new rule) | `gate.new_rule` decides (below) |
| `invalid` | the baseline exists but is broken (YAML, unknown field, conversion) | ERROR, exit 2, check `baseline_validity`, no comparison |

A Git failure (unknown revision, unreadable object, a directory at that path) is an ERROR,
never a new rule (v0.3.1; v0.3.0 read any `git show` failure as a new rule, and an invalid
baseline with a silent candidate as PASS). `gate.new_rule` sets the policy for new rules:
`absolute` (default since 0.4) judges the new rule on its own silence, `must_not_alert`,
recall and false-positive checks; `differential` (the 0.3 default) runs the differential checks
against an empty baseline, so a new rule that alerts on nothing passes them. Existing rules are
always compared with their baseline (docs/METHODOLOGY.md, section 2.1).

### `ci`: every changed rule since a base revision

```
rulegate ci --base-ref origin/main [--rules-dir DIR] [--repo DIR] [--plan] [same options as compare]
```

Lists the rules under `--rules-dir` (default `rules.gating`) changed in `BASE...HEAD`,
following renames across the whole repository. Each added or modified rule goes through
`compare`; a rule renamed or moved into the folder is compared with its old path; a deleted
gated rule is a FAIL, because its detections are lost. A gated rule moved out of the folder, or
renamed to a name that is not a rule file (for example `x.yml.disabled`), counts as deleted.
No change to a gated rule exits 0 and still writes `ci-summary.md` and `ci-summary.json`,
with verdict PASS and `"nothing_to_gate": true`, so a required check always leaves a record
(v0.5). Reports are written as `compare-<rule>.*` in `--report-dir`, with
`ci-summary.md` and `ci-summary.json` listing every changed rule, its change, verdict and exit
code (deletions included), the overall verdict and the INCONCLUSIVE policy in force. Verdicts are
the gate's own: under `warn` an INCONCLUSIVE rule shows INCONCLUSIVE with exit 0, never PASS.
A change that modifies gated rules **and** a gate input (the configuration file, or an attack or
benign manifest it names, when they are inside the repository) is a FAIL, listed with change
`gate inputs`: the rules would otherwise be judged by limits or scenarios the same change rewrote.
A gate-input change alone gates nothing, exits 0 and is reported for review by hand.
`--github-summary` appends the same table to the job summary. Fetch
the base history first (`actions/checkout` with `fetch-depth: 0`).

`--plan` (v0.5) prints the list of changed gated rules and gate inputs as JSON (schema
`rulegate.ci-plan/1`) and exits 0, without reading any rule or dataset. Its `needs_data` field is
`true` when at least one changed rule is not a deletion. The composite action uses it to skip the
dataset download (about 650 MB) on pull requests that change no rule, so a required RuleGate
check costs seconds there.

### `evaluate`: absolute checks

```
rulegate evaluate [RULES ...] [--dev] [same report and policy options]
```

Without arguments, evaluates every rule of `rules.gating`. Reports recall with exact one-sided
bounds (cluster unit by default), `must_not_alert` violations and the benign alert rate with
exact Poisson bounds. Recall is INCONCLUSIVE when no `public_attack` scenario is available,
for example on synthetic data only (ERROR in 0.3). `--dev` restricts the run to dev scenarios
and the dev part of the benign data, for tuning; the held-out data is never read with `--dev`.

### Report options (evaluate, compare, ci)

- `--report-dir DIR` writes `<name>.md`, `.json`, `.html` and `.sarif` (default set). The
  `summary` format writes the short Markdown used for `$GITHUB_STEP_SUMMARY`.
- `--json` prints the JSON result to standard output instead of Markdown.
- `--github-summary` appends the summary to the file named by `$GITHUB_STEP_SUMMARY`, if set.
- With `SOURCE_DATE_EPOCH` set, `generated_at` is fixed and the run duration is left out, so identical
  inputs give identical files. `rulegate demo` always sets it.

The JSON result carries `schema_version`, the RuleGate version, rule and dataset SHA-256
digests, every check with its measurement and reasons, and per-scenario results. The HTML report
is a single file with no external resource and a restrictive Content-Security-Policy.

### `report`: render a saved result

```
rulegate report RESULT.json --format md|json|html|sarif|summary [--out FILE]
```

Re-renders a JSON written by `evaluate`, `compare` or `ci`. An unknown `schema_version` is an
ERROR.

## Data commands

### `datasets`

```
rulegate datasets list|size|fetch|verify|prepare [--split dev|heldout|test] [--attack-only] [--delete-archives]
```

- `list`: every pinned scenario and benign asset with its split, cluster or host, source and
  licence (and category and size for benign assets).
- `size`: benign download size and free disk space before fetching.
- `fetch`: download over HTTPS only (or `file://` for a local mirror), enforce
  `datasets.max_download_mb` while streaming, verify the SHA-256 pin. Files already cached with
  the right digest are kept. A benign asset whose prepared file already matches its pin is not
  downloaded again (v0.5), so a CI cache of prepared files is enough. Nothing from a dataset is ever executed: zip members are parsed in
  memory as JSON lines, and from a tar archive only the one named regular file is extracted,
  under a flat name, after size and free-space checks.
- `verify`: recompute every cached digest; exit 2 if one is missing or altered.
- `prepare`: convert the benign EVTX archives to JSON lines and split them by host into dev and
  test parts. `--delete-archives` removes each archive once its prepared file is written. An
asset with no archive but a valid prepared file is reported `up to date` (v0.5).

`rulegate fetch` is the v0.2 alias for downloading the attack scenarios.

### `validate`

```
rulegate validate PATH [PATH ...]
```

Each PATH is a rule file or a folder; a folder contributes its `*.yml` and `*.yaml` files, not
recursively (v0.5). A folder with no rule is a usage error (exit 2). Checks YAML, log source, field names against the Sysmon schema (plus `fields.extra` in the
configuration) and conversion to SQL. Exit 0 or 2.

### `doctor`

Prints the RuleGate and Python versions, required packages, the optional `evtx` package, Git,
the configuration, the pinned scenarios and how many are cached, the benign manifests and free
disk space. Exit 2 if a required package or the configuration is broken.

### `demo`

```
rulegate demo [--out DIR] [--format FORMAT]
```

Writes a self-contained synthetic project under `DIR` (default `rulegate-demo`) and runs nine
rule changes: a safe tightening (PASS), a lost scenario (FAIL), excessive new noise (FAIL), a
misspelt field (ERROR), one new benign alert to review (INCONCLUSIVE), new alerts on labelled
background (FAIL), a quiet new rule on synthetic data (INCONCLUSIVE), a new rule silent on every
scenario (FAIL) and a rule retired through `status: deprecated` (FAIL). Prints a table and writes `SUMMARY.md` and the reports. Exit 0
when every case reaches its expected verdict, 2 otherwise. Offline and deterministic.

## v0.2 lab protocol commands

These implement the frozen protocol in [BENIGN_PROTOCOL.md](BENIGN_PROTOCOL.md) for data you
collect yourself in a lab. They are kept, tested, and use the same bounds-based statuses as the
gate (see METHODOLOGY §2.2).

| Command | Purpose |
|---|---|
| `size --pilot PILOT.yaml` | derive the collection duration from 24 h pilot exports |
| `export INPUT.xml OUTPUT` | convert Sysmon XML to pseudonymised JSON lines (`--key-file` or `RULEGATE_PSEUDO_KEY`) |
| `lab-check` | compare the lab host records before the pilot |
| `test-run` | the single evaluation on the sealed lab test part, appended to a hash-chained log anchored to Git; one run at a time (`<log>.lock`) |
| `test-log` | list test runs and their status, and whether the log is tracked in Git |
| `ablate` | rule ablations on the lab dev part only; never gates |

## Configuration keys

Unknown top-level keys and unknown keys under `gate`, `rules`, `benign` and `testrun` are an
error (exit 2), because a misspelt key would be ignored silently (v0.3.1). The defaults are
those of the shipped `rulegate.yaml`:

| Key | Default | Meaning |
|---|---|---|
| `gate.confidence` | 0.95 | one-sided confidence of every bound |
| `gate.inconclusive_policy` | strict | exit code mapping for INCONCLUSIVE |
| `gate.new_rule` | absolute | `absolute` or `differential`: how a rule without baseline is judged (0.3 default: differential) |
| `gate.recall.min` | 0.85 | target recall, judged on the lower bound |
| `gate.recall.unit` | cluster | `cluster` or `scenario`; cluster counts independent hosts or campaigns |
| `gate.recall.split` | heldout | split used for recall outside `--dev` |
| `gate.must_not_alert.max` | 0 | tolerated new alerts on labelled background events |
| `gate.regression.max_lost` | 0 | tolerated lost scenarios |
| `gate.fp.budget_per_10k` | 2.0 | benign alert budget per 10,000 eligible events |
| `gate.fp.min_hosts` | 3 | hosts needed before a FP PASS |
| `gate.fp.max_host_share` | 0.5 | largest share of events one host may contribute for a FP PASS |
| `gate.fp.group_window_s` | 60 | window that groups bursts of alerts from one source |
| `gate.fp.max_new_alerts` | 0 | new benign alerts tolerated in `compare` before review (INCONCLUSIVE) or FAIL (above budget on the lower bound) |
| `datasets.max_download_mb` | 200 | per-file download limit |
| `datasets.max_extract_mb` | 4096 | extraction limit per archive |
