# Existing tools and RuleGate's position

Author: Amal Karaoud. Checks dated 2026-12-15. Each row cites what was read; "not documented"
means the cited documentation did not describe the feature, not that the feature cannot exist.

## 1. Tools studied

| Tool | Licence | What it is | Evidence read |
|---|---|---|---|
| SigmaHQ CI (`regression-tests.yml`, `goodlog-tests.yml`) | DRL 1.1 (rules), repo workflows | The public Sigma rule repository's own CI | Workflow files and `regression_data/README.md` at SigmaHQ commit `97a340d` (2026-12-10) |
| rsigma / `rsigma-action` (Timescale) | MIT | Rust Sigma toolkit: lint, validate, backtest, coverage, scorecard | rsigma.io testing and scorecard pages; ITNEXT article "Detection-as-code in one GitHub Action with rsigma" (2026) |
| pySigma / sigma-cli | LGPL-2.1 (pySigma) | Rule parsing, validation (`sigma check`) and conversion to backend queries | Project documentation (used by RuleGate itself) |
| Zircolite | LGPL-3.0 | Sigma rules on EVTX/JSON via an SQLite backend, for triage | GitHub repository and docs |
| Chainsaw, Hayabusa | GPL-3.0 / Reciprocal Public License 1.5 | Fast EVTX hunting and timeline tools with Sigma support | Repositories |
| Splunk security_content / contentctl / Attack Range | Apache-2.0 (contentctl) | Detection-as-code for Splunk, tested by simulating attacks in a lab and checking the search returns results | Splunk blog "CI/CD Detection Engineering" part 2 (2020-07-31), TOTAL-REPLAY blog (2026-02-03) |
| Elastic detection-rules | Elastic License 2.0 | Detection-as-code for Elastic: schema and query validation, unit tests on rule metadata | Elastic Security Labs "Detection as code timeline and new features" (2026-02-04) |
| Panther Analysis Tool | Apache-2.0 | Python detections with unit tests on mock events | docs.panther.com "Testing" |
| Breach-and-attack simulation (AttackIQ, SCYTHE, Picus, and others) | Commercial | Run attack emulations in the customer's environment and check alerts | Vendor pages |

## 2. Capability matrix

`Yes` = documented; `Partial` = a weaker form exists; `No` = not documented in the sources read.

| Capability | SigmaHQ CI | rsigma | sigma-cli | Zircolite / Chainsaw / Hayabusa | Splunk contentctl | Elastic DaC | Panther PAT | RuleGate v0.2 (today) | RuleGate v0.3 (target) |
|---|---|---|---|---|---|---|---|---|---|
| Rule syntax / schema validation | Yes | Yes | Yes | Partial | Yes | Yes | Yes | Partial (pySigma parse) | Yes, plus field allow-list |
| Unknown field rejected | Partial (validators) | Partial (field drift, informational) | Partial | No | Yes (schema) | Yes (schema) | n/a | **No (silent, audit point 8)** | Yes |
| Positive test on real attack data | Yes (`match_count` per rule) | Yes (`at_least`/`exactly`) | No | No (hunting) | Yes (lab run) | No | Yes (mock events) | Yes | Yes |
| Ground truth independent of the rule | Partial (sample chosen by rule author) | Partial | n/a | n/a | Yes (Atomic test) | n/a | No (author mocks) | **No (audit point 2)** | Yes (dataset documentation, held-out manifest committed first) |
| Expected event identified (not just "some match") | No (count only) | No (count only) | n/a | n/a | No | n/a | Yes (per mock) | Yes | Yes |
| Benign / goodware check | Yes (zero-match on evtx-baseline, allow-list) | Partial (unexpected fires on a corpus) | No | No | No | No | No | Designed, never run | Yes |
| FP as a rate with uncertainty | No | No | No | No | No | No | No | Designed (Poisson, option A) | Yes (bounds, three-way verdict) |
| `must_not_alert` labeled benign inside attack data | No | Partial (`at_most`) | No | No | No | No | Yes (mock `false` cases) | **No (audit point 1)** | Yes |
| Diff of two rule versions, lost/new scenarios | No | No (field-set drift only) | No | No | No | No | No | No | **Yes (core feature)** |
| Recall with a confidence interval | No | No | No | No | No | No | No | No | Yes (Clopper-Pearson) |
| Insufficient-data detection (INCONCLUSIVE) | No | No | No | No | No | No | No | Yes (N, host share) | Yes, extended |
| Corpus quality report (concentration, duplicates, parse errors, time span) | No | No | No | Partial | No | No | No | Partial | Yes |
| Host clustering / non-independence | No | No | No | No | No | No | No | Partial (host share) | Yes |
| Reproducibility (pinned commits, SHA-256) | Partial (versions pinned) | Yes (binary attestation) | n/a | n/a | Partial | Partial | n/a | Yes | Yes |
| Machine-readable reports | Annotations | JUnit, JSON, PR comment | JSON | JSON/CSV | JSON | JSON | JSON | MD, JSON | MD, JSON, HTML, SARIF, GitHub summary |
| Production feedback (triage dispositions) | No | Yes (scorecard) | No | No | No | No | No | No | Out of scope (roadmap) |
| Engine coverage beyond Sigma on Windows | All Sigma logsources | Many | Many backends | Windows EVTX | Splunk SPL | Elastic queries | Python | Sysmon EID 10 only | Sysmon/Windows Sigma, EID 10 first |

## 3. What this means for RuleGate

Not novel, and RuleGate must not claim it is:
- Running Sigma on EVTX with SQLite (Zircolite does it).
- Positive regression tests per rule (SigmaHQ CI, rsigma backtest, Panther, contentctl).
- A zero-match goodware check on evtx-baseline (SigmaHQ goodlog job).

Defensible differentiation, in the sources read:
1. **Version-to-version decision**: compare the baseline rule and the candidate rule on the same
   frozen scenarios and benign data, and name the scenarios lost and gained. None of the tools
   above documents this; rsigma only diffs field-name sets.
2. **Statistical honesty**: recall reported with a Clopper-Pearson bound, FP reported as a rate
   with exact Poisson bounds and a three-way verdict (PASS, FAIL, INCONCLUSIVE). The other tools
   use counts and fixed thresholds.
3. **Knowing when the data cannot decide**: minimum N derived from the FP budget, host-share and
   time-span checks, clustered uncertainty. A zero-match check on 46 host-hours (what SigmaHQ's
   goodlog job runs) cannot show that a rule's FP rate is low; RuleGate says so explicitly.
4. **Ground truth discipline**: expected events taken from dataset documentation, held-out
   manifest committed before rule changes, `must_not_alert` labels, data categories never mixed.

Positioning statement (safe to publish): *RuleGate is a pre-merge decision gate for changes to
Sigma rules. It complements SigmaHQ-style regression tests by comparing rule versions
scenario by scenario and by reporting false-positive rates with their uncertainty, including
when the available data is too thin to decide.*

Limits of this comparison: documentation-based, licences read from each repository's LICENSE file on 2026-12-15, no hands-on run of the
other tools in this environment. Commercial BAS products validate detections in the customer's
live environment, which RuleGate does not attempt; they are adjacent, not direct competitors.
