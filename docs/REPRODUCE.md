# Reproducing the results (0.5)

Author: Amal Karaoud. Every number in the README comes from the commands below. Run them on an
analysis machine or a lab virtual machine: they download public data and never collect anything
from the machine they run on.

| What | Download | Disk | Time and memory (measured 2026-12-15/16, Linux, 4 vCPU) |
|---|---:|---|---|
| Synthetic demo (no network) | 0 | under 1 MB | about 1 s, 43 MB |
| Attack scenarios (22 files) | about 25 MB | about 25 MB | seconds after download |
| Benign corpus (7 archives) | 621 MB | the archives plus one extracted EVTX at a time (the largest is about 1.7 GB) during `prepare`; under 1 MB of prepared files after `--delete-archives` | `prepare` 129 s; each `compare` or `evaluate` about 16 s and 1.6 GB of memory |

## 1. Install

Python 3.11, 3.12 or 3.13 is required. The `evtx` extra reads the benign EVTX archives.

**Linux or macOS**

```bash
git clone https://github.com/Amalkaraoud/Rulegate.git
cd Rulegate
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements/runtime.txt
.venv/bin/python -m pip install --no-deps -e .
.venv/bin/rulegate --version
```

**Windows (PowerShell)**

```powershell
git clone https://github.com/Amalkaraoud/Rulegate.git
cd Rulegate
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements\runtime.txt
.\.venv\Scripts\python.exe -m pip install --no-deps -e .
.\.venv\Scripts\rulegate.exe --version
```

Below, `rulegate` stands for `.venv/bin/rulegate` or `.\.venv\Scripts\rulegate.exe`.

## 2. The synthetic demo (no network)

```bash
rulegate demo --out demo
```

Expected: nine cases, each reaching its expected verdict, and the line `demo OK`. The reports are
in `demo/reports/`. `python tools/pr_demo.py --out pr-demo` runs the sixteen local pull-request
branches ([PR_DEMO.md](PR_DEMO.md)).

## 3. Download and check the public data

```bash
rulegate datasets size                      # benign download size and free disk space
rulegate datasets fetch                     # HTTPS only; every file checked against its SHA-256
rulegate datasets prepare --delete-archives # EVTX to JSON lines, split by host into dev and test
rulegate datasets verify
```

A file whose digest differs from the manifest is refused and not kept. The manifests are in
`datasets/attack/` (attack scenarios, each labelled `dev` or `heldout`) and `datasets/benign/`
(`evtx_baseline.yaml`, the NextronSystems evtx-baseline corpus, Apache-2.0). Sources and licences:
[research/DATASETS.md](research/DATASETS.md).

## 4. Reproduce each result

| Result in the README | Command | Expected |
|---|---|---|
| The v0.3 rule revision passes the gate | `rulegate compare --candidate rules/rulegate/lsass_suspicious_access.yml --baseline-ref 543afb4` | **PASS**, exit 0; baseline rule SHA-256 `21b3126315f1`, candidate `282ec329a9ef`; 0 lost, 0 new benign alerts, 54 removed |
| Recall is INCONCLUSIVE, the presumed-benign FP rate is FAIL | `rulegate evaluate` | exit 1; recall 15/16 held-out scenarios in 9 clusters, cluster bound [0.571, 0.994]; 6,261 alerts on 7,401 eligible events, lower bound 7,124.99 per 10k |
| Dropping the full-access mask is blocked | copy the rule, remove the line `- '0x1fffff'`, then `rulegate compare --candidate <copy>` | **FAIL**, exit 1; 11 scenarios lost (8 held-out, 3 dev) |
| The realistic regression of the GitHub demo | the two commits in [PR_DEMO.md](PR_DEMO.md), "On GitHub" | FAIL (6,232 of 6,261 benign alerts removed, 11 scenarios lost), then PASS (11 removed) |
| Where the benign alerts come from | `python tools/benign_breakdown.py --baseline-ref 543afb4 --rule rules/rulegate/lsass_suspicious_access.yml` | test split: `procexp64.exe` (Process Explorer) 3,750 and `avastinst4.exe` 2,379 of the candidate's 6,261 alerts ([research/GAP_ANALYSIS.md](research/GAP_ANALYSIS.md)) |
| Engine scale | `python tools/benchmark.py` | about 6.5 s and 957 MB for 1,000,000 synthetic events ([BENCHMARKS.md](BENCHMARKS.md)) |

Compare your report with the recorded one in
[evaluation/2026-12-15-lsass-revision/](evaluation/2026-12-15-lsass-revision/). Only the time
stamps, the durations and the RuleGate version line may differ; with `SOURCE_DATE_EPOCH` set,
two runs give byte-identical reports.

## 5. The quality checks

```bash
python -m pip install --require-hashes -r requirements/ci.txt
ruff check src tests tools
mypy && mypy --platform win32 && mypy --platform darwin
python -m pytest --cov=rulegate --cov-branch --cov-fail-under=95
python tools/mutation_check.py
```

## 6. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `evtx` import error during `prepare` | the extra is missing: `pip install --require-hashes -r requirements/runtime.txt` installs it |
| `not enough disk space to extract` | free about 2.5 GB (archives plus the largest extracted EVTX); `datasets size` shows the download size and the free space |
| `sha256 mismatch` on fetch | the upstream file changed or the download was cut; the file is not kept. Retry once; if it persists, the pin must be reviewed, never edited to match |
| recall is INCONCLUSIVE with "no labelled public attack scenario applies to this rule" | `datasets fetch` has not run, or ran in another folder: paths are relative to where you run `rulegate` |
| `--baseline-ref 543afb4` not found | the clone is shallow: `git fetch --unshallow` |
| On Windows, `rulegate` is not recognised | use the full path `.\.venv\Scripts\rulegate.exe`, or activate the environment with `.\.venv\Scripts\Activate.ps1` |
