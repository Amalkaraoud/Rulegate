# RuleGate decision methodology (v0.5)

Author: Amal Karaoud. This document defines what RuleGate measures and how it turns
measurements into PASS, FAIL, INCONCLUSIVE or ERROR. The benign collection protocol is in
`BENIGN_PROTOCOL.md` and the criteria for a validated benign corpus in
`BENIGN_CORPUS_PROTOCOL.md`. The v0.1 point-estimate method is kept for the record in
[history/METHOD-v0.1.md](history/METHOD-v0.1.md).

All numbers in tables were computed with exact formulas (SciPy `beta.ppf`, `chi2.ppf`), and the
same formulas are implemented and unit-tested in `rulegate.stats`.

## 1. Definitions

| Term | Definition |
|---|---|
| Eligible event | An event of the rule's log source that passed validation: for the LSASS family, Sysmon channel, EventID 10, `TargetImage` ending in `\lsass.exe`, required base fields present, deduplicated on (`Computer`, `EventRecordID`) |
| Scenario | One documented attack execution in one dataset file, with a source, a split (`dev` or `heldout`) and a cluster (environment/host) |
| Expected event | An event matching the scenario's `expected` criteria, written from the dataset's documentation, never from the rule |
| Detected scenario | At least one alert falls on an expected event |
| Lost scenario | Detected by the baseline rule version, not detected by the candidate |
| New scenario | Detected by the candidate, not by the baseline |
| `must_not_alert` violation | An alert on an event matching the scenario's `must_not_alert` criteria (labeled background activity) |
| Unexpected alert | An alert in an attack file on an event that is neither expected nor `must_not_alert`; reported, not scored |
| False positive (benign corpus) | Any alert on an eligible event of a benign corpus |
| FP rate | FP / eligible events, expressed per 10,000 eligible events |
| Alerts per host-day | FP / (sum over hosts of observed days); the operational cost unit |
| Alert group | Alerts on the same host with the same source image and access mask within 60 s; a proxy for analyst tickets |

## 2. Verdict model

Every check returns one of four values. The rule's verdict is the worst value over its checks, in
the order ERROR > FAIL > INCONCLUSIVE > PASS.

| Check | PASS | FAIL | INCONCLUSIVE | ERROR |
|---|---|---|---|---|
| Rule validity | parses, converts, every field known | | | parse/convert error, **unknown field**, empty query |
| Baseline validity | | | | the baseline exists but is invalid, or Git cannot read it |
| Rule in service (0.5) | the candidate keeps an active Sigma `status` | the candidate sets `deprecated` or `unsupported`, the baseline did not | | |
| Regression (version diff) | no lost scenario | lost scenarios > `regression.max_lost` (default 0) | no applicable scenario (0.4) | candidate cannot run |
| Silence (absolute, 0.4) | at least one applicable scenario detected | no applicable labelled scenario detected, although their expected events are in the data | no applicable scenario, or every silent scenario lacks a field the rule reads | |
| `must_not_alert` | no (new) violation, on at least one labelled background event | violations > `must_not_alert.max` (default 0) | no labelled background event in the applicable scenarios (0.4) | |
| Recall (absolute) | cluster lower bound ≥ `recall.min` | cluster upper bound < `recall.min` | otherwise, no applicable held-out scenario, or no `public_attack` scenario at all (0.4; 0.3: ERROR) | |
| New benign alerts (version diff) | new alerts ≤ `fp.max_new_alerts` (default 0) | more, and their rate alone exceeds the budget on its lower bound (0.5) | more, below that bound: review them | |
| FP rate | upper bound ≤ budget, data sufficient, `validated_benign`, no data-quality note | lower bound > budget | otherwise, data insufficient, or data-quality notes (truncated file, cross-asset duplicates, lab validity problems) | a pinned input is missing or altered |

A rule without baseline (new rule) is judged on its own absolute checks (silence,
`must_not_alert`, recall, false-positive rate) under `gate.new_rule: absolute`, the default since
0.4. `gate.new_rule: differential` (the 0.3 default) compares it with an empty baseline, so a new
rule that alerts on nothing passes; it stays available for compatibility. Existing rules keep the
differential gate. An invalid baseline is never compared: the verdict is
ERROR, because "nothing was detected before" cannot be told apart from "the old rule was
broken" (v0.3.1; v0.3.0 gave PASS for an invalid baseline and a silent candidate).

Every count is over distinct events: each input event gets an identity when it is loaded, and
an event matched by several `condition` items of one rule counts once (v0.3.1; v0.3.0 counted
it once per item).

`must_not_alert` covers every scenario, synthetic ones included: labelled background activity is
a fact about the file, not a statistical estimate, so even demonstration data may count against a
rule. Recall and FP rates never use synthetic data.

The exit code maps the overall verdict: 0 PASS, 1 FAIL, 3 INCONCLUSIVE (or 0/1 per the
`inconclusive_policy`), 2 ERROR (usage or runtime error). An ERROR never becomes a PASS.

`inconclusive_policy` (CI): `strict` (exit 3, the default), `fail` (exit 1), `warn` (exit 0; the
verdict stays INCONCLUSIVE in every report, only the exit code changes). A team that has not yet
collected validated benign data may choose `warn` for pull requests; that choice is visible in
the configuration and in every report.

### 2.1 Decision policy (0.4)

The policy below was set by the author on 2026-12-15. It holds for every rule judged on its own
performance, which since 0.4 includes every new rule by default.

| Verdict | When |
|---|---|
| PASS | the data are sufficient **and** every gating check passes |
| FAIL | the rule is silent on every applicable, correctly labelled scenario; or a mandatory check fails (`must_not_alert`, a lost scenario, a deleted or retired rule, a change to its own gate inputs); or the false-positive rate, or the rate of the new alerts alone, exceeds the budget on its exact lower bound |
| INCONCLUSIVE | the data are missing, not representative (synthetic only, dev only, presumed benign, too few hosts, one dominant host, data-quality notes, fields absent from the data) or too few to conclude (bounds straddle the threshold) |
| ERROR | the rule, the configuration, the data or the run is invalid (unknown field, unknown setting, altered pinned input, Git read error, crash) |

**Missing evidence is never a PASS.** A check that has nothing to look at is INCONCLUSIVE: a
`must_not_alert` check with no labelled background event, a regression check with no applicable
scenario, a recall check with no labelled public scenario. In 0.3 the first two read as PASS and
the last as ERROR.

**Applicable scenario.** A scenario counts for silence, recall and regression only when its
expected events are present in the data in scope (the rule's EventID, the Sysmon channel). A
scenario whose annotation matches no event cannot be detected by any rule, so counting it as a
miss would blame the rule for a data defect; it is listed under `not_applicable`. Recall also
leaves out a scenario that lacks a field the rule reads, **whether or not the rule alerted on it**:
leaving out only the misses would raise the measured recall. None of this changes a figure on the
public data shipped today (every scenario holds its expected events and every field).

**Silence.** The silence check counts every applicable labelled scenario, dev and synthetic
included: a rule that raises no expected alert on any of them is defective against those
fixtures, however few they are. A detection there proves little, so the check never stands for
recall: PASS on silence only means "the rule detects something". Silence that is explained only
by fields absent from the data is INCONCLUSIVE.

**Scope of "silent".** "Silent on applicable scenarios" is read as *silent on every applicable
scenario*. Partial misses go through the recall bounds, so that `recall.min` keeps its meaning.
Failing on any single miss would amount to `recall.min: 1.0` on every labelled file, dev included.

**Gate inputs.** A change is not judged by inputs it rewrote. `rulegate ci` fails a change that
modifies gated rules together with the configuration or a manifest it names (a raised limit, a
removed scenario, a relabelled file): this is a mandatory check in the sense of the FAIL row.
Data files are pinned by SHA-256 in the manifests, so changing them needs a manifest change too.

**False positives on presumed benign data.** A lower bound above the budget is FAIL on
`presumed_benign` data as on `validated_benign` data. Some alerts there may be real attacks, but
reporting the case as INCONCLUSIVE would let a noisy rule merge under the `warn` policy. The
report asks for the alerts to be reviewed.

**Excessive new noise (0.5).** In 0.4 any new benign alert in `compare` was INCONCLUSIVE, so
a change that added hundreds of alerts merged under the `warn` policy with the same exit code
as a change that added one. Since 0.5 the new alerts are bounded on their own: with `A_new`
new alerts on `N` eligible events of a benign corpus, RuleGate computes the exact Poisson
bounds of `A_new/N` scaled by the over-dispersion `φ` of the new alerts across hosts (§5.3).
If the lower bound exceeds `fp.budget_per_10k`, the increase alone is established to be above
budget: FAIL. Otherwise the change is INCONCLUSIVE and the report asks for review. In the demo, one
new alert on 799 synthetic events gives a lower bound of 0.64 per 10k (INCONCLUSIVE); 72 new
alerts give 733.84 per 10k (FAIL). This holds on `presumed_benign` data as on `validated_benign` data,
for the reason given above: a FAIL needs only a lower bound.

**Retired rules (0.5).** A Sigma rule whose `status` becomes `deprecated` or `unsupported`
still parses, converts and matches, so the regression checks see no change, yet deployment
pipelines that skip such rules (pySigma's status filters, SigmaHQ release packages) lose every
detection it provided. `compare` therefore FAILs that change, as `ci` FAILs a deleted rule; the
retirement must be reviewed and merged by hand. Keeping an already retired rule retired is not a
change and passes this check.

**Merge.** Under `inconclusive_policy: strict` (the default) only PASS exits 0, so only PASS lets
a pull request merge when the RuleGate job is a required status check (docs/BRANCH_PROTECTION.md).
`fail` and `warn` change the exit code of INCONCLUSIVE only; the verdict in every report stays
INCONCLUSIVE.

### 2.2 The v0.2 commands (audit point 6)

The v0.2 commands (`test-run`, `ablate`, the lab protocol) used point estimates: three alerts on
15,000 events gave a rate of exactly 2.0 per 10k and a PASS. Since v0.3 they use the same bounds
as the gate: PASS needs the Poisson upper bound within the budget, FAIL needs the lower bound
above it, and anything between is `INCONCLUSIVE (bounds straddle the budget)`. Recall statuses
use the Clopper-Pearson bounds the same way. Their exit code is the worst of the rule results
(ERROR 2 > FAIL 1 > INCONCLUSIVE 3 > PASS 0); a missing recall is an ERROR, never a PASS.

## 3. Why a differential gate first

A change to a rule is a decision about **two versions**. The regression check compares them on the
same frozen inputs. Its result is a fact, not an estimate: on these files, scenario S was detected
before and is not detected now. It needs no sample size. The absolute recall and FP checks are
estimates and carry uncertainty (§4, §5).

## 4. Recall

### 4.1 Estimate and bound

Scenario recall is `k/n`. RuleGate reports the one-sided 95% Clopper-Pearson interval:
`LB = Beta⁻¹(0.05; k, n-k+1)`, `UB = Beta⁻¹(0.95; k+1, n-k)`.

| n scenarios | LB if all detected | LB if one missed |
|---:|---:|---:|
| 3 | 0.368 | 0.135 |
| 7 | 0.652 | 0.479 |
| 10 | 0.741 | 0.606 |
| 15 | 0.819 | 0.721 |
| 18 | 0.847 | 0.762 |
| 19 | 0.854 | 0.774 |
| 24 | 0.883 | 0.817 |
| 30 | 0.905 | 0.851 |

With zero misses, `LB ≥ 0.85` needs `n ≥ ln(0.05)/ln(0.85) = 18.4`, so **19 scenarios**. The v0.2
README's "3/3 PASS" therefore supported only "recall is at least 0.37 with 95% confidence".

### 4.2 Held-out discipline

Scenarios are split by provenance before any rule change (`docs/research/DATASETS.md` §3). Only
`dev` scenarios may be inspected while tuning. The held-out manifest is committed in its own commit,
before the rule changes, so the history shows it was not written after the fact.

### 4.3 Non-independent scenarios

Scenarios recorded on the same host by the same operator are correlated (OTRF campaigns 01, 05,
06 and 07 share host MKT01). RuleGate reports, next to `k/n`, the number of clusters `C` and a
conservative cluster-level bound computed with `n_eff = C` and `k_eff = round(C·k/n)`. When
`C < n`, the report says the scenario count overstates the evidence.

This is a conservative heuristic, not an exact method. Taking `n_eff = C` amounts to assuming
that the scenarios inside a cluster are perfectly correlated (an intraclass correlation of 1,
design effect `n/C`), and `k_eff` keeps the observed detection share. When scenarios inside a
cluster are partly independent the true bound lies between the scenario and the cluster bound.
An exact cluster-aware interval (for example a beta-binomial model) would need more clusters than
the public data offers to estimate the correlation; it is listed under future work.

The verdict uses the cluster bound by default (`gate.recall.unit: cluster`); `unit: scenario`
is available for a team that documents why its scenarios are independent. With the 16 held-out
scenarios of v0.3 in 9 clusters, 15 detected gives a scenario lower bound of 0.736 and a cluster
lower bound of 0.571: INCONCLUSIVE against 0.85 either way. Reaching PASS needs about 19
independent clusters with no miss.

## 5. False positives

### 5.1 Exact bounds

With `A` alerts on `N` eligible events, RuleGate uses exact Poisson bounds on the count
(`U(A) = χ²(0.95; 2A+2)/2`, `L(A) = χ²(0.05; 2A)/2`) divided by `N`:

| A | U(A) | N needed for U(A)/N ≤ 2 per 10k | L(A) |
|---:|---:|---:|---:|
| 0 | 2.996 | 14,979 | 0 |
| 1 | 4.744 | 23,720 | 0.051 |
| 2 | 6.296 | 31,479 | 0.355 |
| 3 | 7.754 | 38,769 | 0.818 |
| 5 | 10.513 | 52,566 | 1.970 |

### 5.2 The 15,000 threshold

The v0.2 threshold `min_benign_events = 15000` is exactly the "rule of three" for a budget of
2 per 10,000: with zero alerts, `N ≥ 3/0.0002 = 14,979` is the smallest N for which the upper bound
meets the budget. In v0.3 the threshold is **derived**, not configured: `N_min(A) = U(A)/budget`.
The audit's example (`A = 3`, `N = 15,000`) gives an observed rate of 2.0 per 10k but bounds
[0.55, 5.17] per 10k: **INCONCLUSIVE**, where v0.2's point-estimate rule returned PASS.

### 5.3 Hosts, time and bursts

Benign events are not independent: one installer produced 2,379 LSASS accesses in minutes on one
evtx-baseline host. RuleGate therefore:
- refuses PASS when fewer than `min_hosts` (default 3) hosts contribute, or when one host holds
  more than `max_host_share` (default 0.5) of eligible events;
- computes an over-dispersion factor across hosts, `φ = max(1, X²/(H−1))` with
  `X² = Σ_h (A_h − N_h·r)² / (N_h·r)`, `r = A/N`, and scales the exact bounds to `A/φ` alerts on
  `N/φ` events (quasi-Poisson). With `A = 0`, `φ = 1`;
- reports alerts per host-day and alert groups next to the per-10k rate, because analyst cost
  follows tickets and days, not events.

### 5.4 Data categories

| Benign category | PASS possible | FAIL possible |
|---|---|---|
| `validated_benign` | Yes | Yes |
| `presumed_benign` | No (best case INCONCLUSIVE) | Yes, labeled "on presumed-benign data", with the alerts listed for review |
| `background` inside attack files | No rate; only `must_not_alert` checks | via `must_not_alert` |

Corpora are never pooled to reach `N_min`; each corpus gets its own line in the report.

Since 0.4 a manifest that declares `validated_benign` must name a human review record whose
SHA-256 matches, or the run stops with ERROR; RuleGate never promotes `presumed_benign` data by
itself ([BENIGN_CORPUS_PROTOCOL.md](BENIGN_CORPUS_PROTOCOL.md)).

### 5.5 What the public data supports today (measured)

On NextronSystems evtx-baseline (presumed benign, 7 hosts, 7,637 eligible events, about 46
host-hours), the v0.2 gating rule raises 6,435 alerts. Lower bound ≫ 2 per 10k: FAIL on
presumed-benign data. Even a rule with zero alerts would get at best INCONCLUSIVE, because
`N < 14,979` and one host holds 62% of the events. Turning that into PASS needs the lab
collection described in `BENIGN_PROTOCOL.md`.

## 6. Metrics kept separate

Reports show these side by side and never merge them into a single score: scenario recall and
its bounds, per-scenario detection, lost/new scenarios, `must_not_alert` violations, unexpected
alerts, FP count and rate with bounds, alerts per host-day, alert groups, host and process
concentration, corpus quality (parse errors, duplicates, time span, hosts), and the data category
of each input. Precision and F1 are not reported: they depend on the attack-to-benign ratio of
the test set, which is arbitrary here.

## 6b. Order of the checks

Validity first: an invalid candidate or baseline stops the comparison (ERROR). Then, when both
versions are usable, `rule_status`, regression, `must_not_alert` and the new benign alerts, in
that order in the report. The absolute checks (silence, recall, FP rate) gate only a new rule
under `gate.new_rule: absolute`; for an existing rule they are context. The overall verdict is
the worst gating verdict (ERROR > FAIL > INCONCLUSIVE > PASS), whatever the order.

## 7. Multiple rules

Each rule is decided at a one-sided 95% level. With many rules evaluated at once, some
INCONCLUSIVE or FAIL results will happen by chance; the report counts how many rules were
evaluated so a reader can judge this. No correction is applied (listed in LIMITATIONS).

## 8. Reproducibility

Every input is pinned (commit, URL, SHA-256), parsing is deterministic, no random sampling is used,
and the JSON report records the RuleGate version, the configuration hash, the input hashes and the
rule hashes. Re-running the same command on the same inputs gives a byte-identical JSON report
except for `generated_at` and the run duration; when `SOURCE_DATE_EPOCH` is set, `generated_at`
is fixed, the duration is left out and the whole report is byte-identical. Verified: `rulegate demo` produces identical reports (all formats) on
Python 3.11 and 3.13.

## 9. The single held-out judgement of the v0.3 rule revision

The revision of `rules/rulegate/lsass_suspicious_access.yml` was designed with `--dev` only (dev
scenarios and benign dev assets), then judged once with `compare` against the v0.2 version on the
held-out scenarios and the benign test assets. The result is recorded unchanged in
`docs/evaluation/2026-12-15-lsass-revision/` and summarised in `docs/EVALUATION.md`. Caveat: while
labelling the held-out manifests, the author saw the v0.2 rule's aggregate result (21 of 22
scenarios) and its WmiPrvSE alerts on held-out data; the revision filters WmiPrvSE, a decision also
supported by the dev data (two WmiPrvSE alerts on benign dev assets).
