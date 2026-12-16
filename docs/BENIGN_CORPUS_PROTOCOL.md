# Independent benign corpus protocol (0.4)

This protocol says how a benign corpus earns the category `validated_benign`, the only category
on which RuleGate can return a false-positive PASS. It complements
[BENIGN_PROTOCOL.md](BENIGN_PROTOCOL.md) (the v0.2 lab collection) and
[research/DATASETS.md](research/DATASETS.md) (the public sources).

Status in 0.5 (unchanged since 0.4):

| Part | Status |
|---|---|
| A `validated_benign` manifest must name a review record whose SHA-256 matches (section 3) | implemented and tested |
| `presumed_benign` is never promoted automatically: no code path changes a category | implemented and tested |
| An independent corpus collected and reviewed under this protocol | **not done**: no such corpus exists yet |
| The dual-use label of section 5 | **not implemented**: a decision to take before the next corpus |

## 1. Why this protocol exists

Until 0.3.1 the category was one line in a manifest. Writing `category: validated_benign` above
the NextronSystems baseline would have let a rule PASS on data that nobody at the project had
looked at. Third-party baselines are useful, but "a vendor published it as goodware" is not
evidence that it holds no attack activity, and a rule that alerts on it may be right
([research/GAP_ANALYSIS.md](research/GAP_ANALYSIS.md): Process Explorer and an antivirus
installer open LSASS with full access on the test hosts).

An absence of evidence never reads as quality. So the category now has to be backed by a record
that a person signed and that RuleGate can check has not changed since.

## 2. Categories and what each can support

| Category | Where it comes from | What the gate can conclude |
|---|---|---|
| `synthetic` | Generated events (tests, the demo, the PR demo) | As `presumed_benign`: FAIL above budget on the lower bound, otherwise INCONCLUSIVE, never PASS |
| `presumed_benign` | A third-party baseline, or own data not yet reviewed | FAIL when the rate is above budget on its lower bound; otherwise INCONCLUSIVE, never PASS |
| `validated_benign` | Data reviewed under section 4, with a record (section 3) | PASS or FAIL against the budget |
| lab corpus | The v0.2 lab collection ([BENIGN_PROTOCOL.md](BENIGN_PROTOCOL.md)) | Treated as validated by construction (section 6) |

A corpus moves from `presumed_benign` to `validated_benign` only by a person editing its
manifest and adding a review record. RuleGate has no command, option or heuristic that does it.

## 3. The review record that RuleGate checks

A `validated_benign` manifest, public (`benign.public_manifests`) or JSON lines
(`benign.jsonl_manifests`), carries a `validation` block:

```yaml
category: validated_benign
validation:
  by: "Reviewer name or role"
  date: "2027-01-20"            # YYYY-MM-DD, the day the review was finished
  method: "every eligible event of the superset in section 4.2 read by hand"
  record: "review-2027-01-20.md" # a file beside the manifest
  record_sha256: "<sha256 of that file>"
```

On load, RuleGate stops with ERROR (exit 2) when the block is missing, a key is empty, the date
is not a date, the record path leaves the manifest's folder, the file is missing, or its SHA-256
differs. The block is copied into the corpus metadata of public manifests.

What RuleGate cannot check: that the review happened, that it was done well, or that the person
named exists. The record makes the claim explicit, reviewable in a pull request, and impossible
to change silently afterwards. A pull request that adds or edits a record changes a gate input,
so `rulegate ci` refuses it in the same change as a rule (docs/CLI.md).

## 4. Collecting and reviewing an independent corpus

### 4.1 Independence

The corpus is independent when none of it influenced the rules it will judge:

- **Different hosts and sources** from the dev data used to write or tune the rules. The
  NextronSystems test hosts (win2022-ad, win11-2023, azure) are consumed by the v0.3 revision
  and cannot serve as an independent test again.
- **Frozen before use.** Files, SHA-256, split and labels are committed before any rule is run on
  the test part, as in BENIGN_PROTOCOL.md section 7.
- **Split by host**, never by event, so that one machine's habits do not land on both sides
  (`check_benign_splits` already refuses a file or host in both splits).
- **One test run per rule revision.** A result that leads to a rule change makes that test part
  dev data for the next round.

### 4.2 Review method

Reviewing only the alerts of the rules under test is biased: it confirms the events the rules
already flag and never looks at the rest. The review covers a superset fixed in advance:

1. Every eligible event of the common denominator (Sysmon EID 10, target lsass.exe) on every
   host, or a random sample of at least 1,000 events per host when that is too many, with the
   seed recorded.
2. For each event: source process, access mask, call trace when present, and a disposition:
   `benign`, `dual-use` (section 5), `suspicious` or `unknown`.
3. Host provenance: who ran the host, what software was installed, what workload ran, and
   whether any security testing happened during the window.

A single `suspicious` or `unknown` event that cannot be resolved keeps the corpus
`presumed_benign`, or removes that host from it, with the reason in the record.

### 4.3 The record

The record is a Markdown file beside the manifest. A template:

```markdown
# Benign review record

- Corpus: <manifest name>, files and SHA-256 as committed in <commit>
- Reviewer: <name or role>; second reviewer: <name or role, or "none">
- Window reviewed: <UTC start> to <UTC end>; hosts: <list>
- Superset reviewed: <all eligible events | sample of N per host, seed S>
- Dispositions: benign <n>, dual-use <n>, suspicious <n>, unknown <n>
- Host provenance: <owner, software, workload, security testing during the window>
- Decision: validated_benign | presumed_benign | hosts removed: <list and reason>
- Limits: <what was not checked>
```

### 4.4 Data handling

- No collection on a personal computer. Data comes from public datasets or from dedicated lab
  machines with no personal accounts or documents.
- Exports are pseudonymised before they leave the lab (`rulegate export` with a key file:
  HMAC-SHA256 tokens for user, host and domain names, profile paths and SIDs); tests and
  examples use fictitious identities only.
- Raw exports, keys and records that name real people stay out of Git. A record committed with
  a manifest names a role, not a person, when the reviewer prefers.

## 5. Dual-use tools: a decision to take before the next corpus

Administrator and security tools (Process Explorer, antivirus engines, backup and EDR agents)
open LSASS with wide access for legitimate reasons. Whether an alert on them is a false positive
is a policy question, not a data question. The gap analysis shows that on the current test split
these tools are 97 % of the alerts.

Proposed rule, **not implemented**: the review in section 4.2 marks such events `dual-use`; the
manifest declares whether `dual-use` events count in the false-positive numerator. The choice is
written in the manifest before the test run and cannot change after it. Applying it to the
consumed NextronSystems test split now would be relabelling after the fact.

## 6. The lab corpus

The v0.2 lab corpus is built on dedicated hosts with a scripted workload, a pilot and validity
checks (BENIGN_PROTOCOL.md sections 3 and 6). RuleGate treats it as validated by construction
and does not ask for a review record. Residual risk: a lab host that ran an unexpected tool, or a
workload that includes a dual-use tool, is still counted as benign. The pilot report is the place
to check this until the lab manifest also carries a record.
