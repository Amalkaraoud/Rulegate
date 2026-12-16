"""Targeted mutation check: does the test suite notice a wrong decision rule?

Each mutant changes one decision in a copy of the repository made in a temporary folder
(the working tree is never modified), then runs the tests that cover that decision. A mutant
the tests do not notice ("survived") is a gap in the tests. Exit code 0 when every mutant
is killed, 1 otherwise.

    python tools/mutation_check.py            # all mutants
    python tools/mutation_check.py --list     # show them
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Mutant:
    name: str
    file: str
    old: str
    new: str
    tests: tuple[str, ...]


MUTANTS = (
    Mutant("data-quality notes no longer block a FP PASS", "src/rulegate/gate.py",
           "        if corpus.quality:  # incomplete or doubtful data may hide alerts: no PASS on it\n"
           "            sufficient = False\n",
           "        if corpus.quality:  # incomplete or doubtful data may hide alerts: no PASS on it\n",
           ("tests/test_gate.py",)),
    Mutant("worst() picks the best verdict", "src/rulegate/verdict.py",
           "return max(items, key=lambda v: v.severity)", "return min(items, key=lambda v: v.severity)",
           ("tests/test_verdict.py",)),
    Mutant("empty input passes", "src/rulegate/verdict.py",
           "    if not items:\n        return Verdict.ERROR", "    if not items:\n        return Verdict.PASS",
           ("tests/test_verdict.py",)),
    Mutant("strict policy exits 0 on INCONCLUSIVE", "src/rulegate/verdict.py",
           '{"strict": EXIT_INCONCLUSIVE,', '{"strict": EXIT_PASS,', ("tests/test_verdict.py",)),
    Mutant("ERROR exits 0", "src/rulegate/verdict.py",
           "    if v is Verdict.ERROR:\n        return EXIT_ERROR",
           "    if v is Verdict.ERROR:\n        return EXIT_PASS",
           ("tests/test_verdict.py", "tests/test_cli.py")),
    Mutant("Clopper-Pearson lower bound uses confidence instead of alpha", "src/rulegate/stats.py",
           "lower = 0.0 if k == 0 else beta_ppf(alpha, k, n - k + 1)",
           "lower = 0.0 if k == 0 else beta_ppf(confidence, k, n - k + 1)", ("tests/test_stats.py",)),
    Mutant("Poisson upper bound off by one", "src/rulegate/stats.py",
           "upper = gamma_ppf(confidence, count + 1.0)", "upper = gamma_ppf(confidence, count)",
           ("tests/test_stats.py",)),
    Mutant("over-dispersion can shrink the bounds", "src/rulegate/stats.py",
           "return max(1.0, x2 / (len(hosts) - 1))", "return x2 / (len(hosts) - 1)", ("tests/test_stats.py",)),
    Mutant("recall PASS on the point estimate side of the bound", "src/rulegate/gate.py",
           "    if use_lb >= target:\n        verdict = Verdict.PASS",
           "    if use_ub >= target:\n        verdict = Verdict.PASS",
           ("tests/test_gate.py",)),
    Mutant("cluster bound ignored (k_eff = k)", "src/rulegate/gate.py",
           "k_eff = round(c * k / n)", "k_eff = k if k <= c else c", ("tests/test_gate.py",)),
    Mutant("FP FAIL never triggers", "src/rulegate/gate.py",
           ('reasons.append("no eligible benign event")\n'
            "    elif bounds.lower_per_10k is not None and bounds.lower_per_10k > budget:"),
           ('reasons.append("no eligible benign event")\n'
            "    elif bounds.lower_per_10k is not None and bounds.lower_per_10k > budget * 1000:"),
           ("tests/test_gate.py",)),
    Mutant("host concentration ignored", "src/rulegate/gate.py",
           'if top_share > float(fp["max_host_share"]):', 'if top_share > 1.0:', ("tests/test_gate.py",)),
    Mutant("min_hosts ignored", "src/rulegate/gate.py",
           'if host_count < int(fp["min_hosts"]):', 'if host_count < 0:', ("tests/test_gate.py",)),
    Mutant("lost detections tolerated", "src/rulegate/gate.py",
           "    if len(lost) > limit:\n", "    if len(lost) > limit + 1:\n", ("tests/test_gate.py",)),
    Mutant("must_not_alert tolerated", "src/rulegate/gate.py",
           "    if count > limit:\n", "    if count > limit + 10:\n", ("tests/test_gate.py",)),
    Mutant("v0.2 FP status back to the point estimate (audit point 6)", "src/rulegate/metrics.py",
           "elif upper is not None and upper <= fp_per_10k_max:",
           "elif per_10k is not None and per_10k <= fp_per_10k_max:",
           ("tests/test_metrics.py", "tests/test_benign.py")),
    Mutant("v0.2 exit code ignores INCONCLUSIVE", "src/rulegate/evaluate.py",
           "order = {0: 0, 3: 1, 1: 2, 2: 3}", "order = {0: 0, 3: 0, 1: 2, 2: 3}",
           ("tests/test_benign.py",)),
    Mutant("download size limit off", "src/rulegate/datasets.py",
           "                if received > limit:", "                if received > limit * 1000:",
           ("tests/test_datasets.py",)),
    Mutant("cached file accepted without its digest", "src/rulegate/datasets.py",
           "    if actual != scenario.sha256:", "    if False:", ("tests/test_datasets.py", "tests/test_cli.py")),
    Mutant("YAML aliases accepted", "src/rulegate/safeio.py",
           "            if isinstance(event, yaml.AliasEvent):", "            if False:", ("tests/test_safeio.py",)),
    Mutant("SQLite authorizer allows writes", "src/rulegate/engine.py",
           "    return sqlite3.SQLITE_DENY", "    return sqlite3.SQLITE_OK", ("tests/test_safeio.py",)),
    Mutant("invalid baseline compared against nothing (v0.3.0 false PASS)", "src/rulegate/gate.py",
           "        checks.append(baseline_check(baseline))\n", "", ("tests/test_gate.py", "tests/test_cli.py")),
    Mutant("Git read error taken for a new rule", "src/rulegate/gate.py",
           "    if shown.returncode != 0:\n        raise GateError(f\"cannot read",
           "    if shown.returncode != 0:\n        return None\n        raise GateError(f\"cannot read",
           ("tests/test_gate.py",)),
    Mutant("overlapping queries counted twice (v0.3.0 double count)", "src/rulegate/engine.py",
           "            if key not in seen:\n                seen.add(key)\n                results.append(row)",
           "            results.append(row)", ("tests/test_engine.py", "tests/test_dedup_property.py")),
    Mutant("system domains matched by substring (v0.3.0 AUTORITECH kept in clear)", "src/rulegate/export.py",
           '    return "system" if d in _SYSTEM_DOMAINS else',
           '    return "system" if "authori" in d or "autori" in d or d in _SYSTEM_DOMAINS else',
           ("tests/test_export.py",)),
    Mutant("shape check of the pseudonymised output skipped", "src/rulegate/export.py",
           "            if residual:\n", "            if residual and False:\n", ("tests/test_export.py",)),
    Mutant("retry of a run whose final record was removed (v0.3.0)", "src/rulegate/testrun.py",
           "        _check_retry_anchored(previous, retry_of, anchor)\n", "", ("tests/test_testrun.py",)),
    Mutant("committed log records may be removed", "src/rulegate/testrun.py",
           '    if not current.replace(b"\\r\\n", b"\\n").startswith(',
           '    if False and not current.replace(b"\\r\\n", b"\\n").startswith(', ("tests/test_testrun.py",)),
    Mutant("no lock between concurrent test runs (v0.3.0)", "src/rulegate/testrun.py",
           "        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)",
           "        fd = os.open(lock, os.O_CREAT | os.O_WRONLY, 0o644)", ("tests/test_testrun.py",)),
    Mutant("tuning and verdict data may share a file or cluster (v0.3.0)", "src/rulegate/datasets.py",
           "    shared = sorted(k for k, v in splits.items() if len(v) > 1)",
           "    shared: list[str] = []", ("tests/test_split_leakage.py",)),
    Mutant("evaluate ignores .yaml rule files (v0.3.0)", "src/rulegate/evaluate.py",
           'RULE_PATTERNS = ("*.yml", "*.yaml")', 'RULE_PATTERNS = ("*.yml",)', ("tests/test_split_leakage.py",)),
    Mutant("gated rule renamed to a non-rule name ignored (v0.3.1)", "src/rulegate/cli.py",
           'if status == "R" and gated(old) and not gated(new):', 'if False:', ("tests/test_cli.py",)),
    Mutant("deleted rules missing from the CI summary", "src/rulegate/cli.py",
           "        rows.append(row)\n", "", ("tests/test_cli.py",)),
    Mutant("CI summary verdict read back from the exit code (v0.3.1)", "src/rulegate/cli.py",
           'code, verdict = int(result["exit_code"]), str(result["verdict"])',
           'code = int(result["exit_code"]); verdict = ("PASS", "FAIL", "ERROR", "INCONCLUSIVE")[code]',
           ("tests/test_cli.py",)),
    Mutant("a change may rewrite its own gate inputs (v0.4)", "src/rulegate/cli.py",
           ("    wanted = {p.resolve().relative_to(root).as_posix() for p in inputs"
            " if p.resolve().is_relative_to(root)}"),
           "    wanted: set[str] = set()", ("tests/test_cli.py",)),
    # v0.4 decision policy: missing evidence never reads as quality.
    Mutant("new rules compared with nothing by default (v0.4)", "src/rulegate/gate.py",
           '    "new_rule": "absolute",', '    "new_rule": "differential",',
           ("tests/test_decision_policy.py", "tests/test_gate.py")),
    Mutant("a rule silent on every labelled scenario passes (v0.4)", "src/rulegate/gate.py",
           "    return {**out, \"verdict\": Verdict.FAIL.value, \"silent_on\": unexplained,",
           "    return {**out, \"verdict\": Verdict.PASS.value, \"silent_on\": unexplained,",
           ("tests/test_decision_policy.py",)),
    Mutant("silence check not gating (v0.4)", "src/rulegate/gate.py",
           'ABSOLUTE_GATING = {"validity", "silence", ', 'ABSOLUTE_GATING = {"validity", ',
           ("tests/test_decision_policy.py",)),
    Mutant("no labelled background reads as PASS (v0.4)", "src/rulegate/gate.py",
           "    elif labelled == 0:\n", "    elif False:\n", ("tests/test_decision_policy.py",)),
    Mutant("no applicable scenario reads as no regression (v0.4)", "src/rulegate/gate.py",
           "    elif not any(applicable(r) for r in cand):\n", "    elif False:\n",
           ("tests/test_decision_policy.py",)),
    Mutant("recall keeps only the missed scenarios that lack a rule field (v0.4)", "src/rulegate/gate.py",
           'no_fields = sorted(r["id"] for r in real if applicable(r) and r.get("fields_absent_from_data"))',
           'no_fields = sorted(r["id"] for r in real if applicable(r) and r.get("fields_absent_from_data")\n'
           '                       and not r["detected"])',
           ("tests/test_decision_policy.py",)),
    Mutant("scenarios without expected events count as misses (v0.4)", "src/rulegate/gate.py",
           '    return int(row.get("expected_events", 0)) > 0', "    return True",
           ("tests/test_decision_policy.py",)),
    Mutant("one manifest line promotes a corpus to validated_benign (v0.4)", "src/rulegate/corpora.py",
           '    if category == "validated_benign":\n        check_validation(data, path)\n    corpus = ',
           "    corpus = ", ("tests/test_corpora.py",)),
    Mutant("an excessive false-positive increase is only INCONCLUSIVE (v0.5)", "src/rulegate/gate.py",
           "        verdict = Verdict.FAIL\n        reasons = [(f\"{len(new_keys)} new alert(s)",
           "        verdict = Verdict.INCONCLUSIVE\n        reasons = [(f\"{len(new_keys)} new alert(s)",
           ("tests/test_gate.py",)),
    Mutant("the FP-increase FAIL ignores the lower bound (upper bound used) (v0.5)", "src/rulegate/gate.py",
           ("        verdict, reasons = Verdict.PASS, []\n"
            "    elif bounds.lower_per_10k is not None and bounds.lower_per_10k > budget:\n"),
           ("        verdict, reasons = Verdict.PASS, []\n"
            "    elif bounds.upper_per_10k is not None and bounds.upper_per_10k > budget:\n"),
           ("tests/test_gate.py",)),
    Mutant("retiring a rule by its Sigma status passes (v0.5)", "src/rulegate/gate.py",
           "    if candidate.disabled and not baseline.disabled:\n",
           "    if False:\n",
           ("tests/test_gate.py",)),
    Mutant("ci --plan asks for no data when a rule is modified (v0.5)", "src/rulegate/cli.py",
           '"needs_data": any(status != "D" for status, _, _ in changed)}',
           '"needs_data": False}',
           ("tests/test_cli.py",)),
    Mutant("SIEM parity PASS without proof that every event was ingested (v0.4)", "tools/siem_parity.py",
           "        elif ingested is None:\n", "        elif False:\n", ("tests/test_siem_parity.py",)),
)


def run_mutant(m: Mutant, python: str, *, apply: bool = True) -> str:
    with tempfile.TemporaryDirectory(prefix="rulegate-mutant ") as tmp:
        copy = Path(tmp) / "repo"
        shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(
            ".git", "data", ".venv", "__pycache__", ".pytest_cache", ".hypothesis", ".ruff_cache", ".mypy_cache"))
        target = copy / m.file
        text = target.read_text(encoding="utf-8")
        if text.count(m.old) != 1:
            return "STALE (pattern not found exactly once)"
        if apply:
            target.write_text(text.replace(m.old, m.new), encoding="utf-8")
        # Inherit the environment so `git` and the system libraries are found on every OS (a fixed
        # Unix PATH hid git on Windows); HOME points at the temporary folder so no user Git
        # configuration applies, and PYTHONPATH makes the mutated copy win over any installed package.
        env = {**os.environ, "PYTHONPATH": str(copy / "src"), "HOME": tmp}
        # A private --basetemp keeps pytest away from the shared temporary root, where a stale
        # "pytest-current" link left by another run can fail the session on Windows.
        done = subprocess.run(
            [python, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "--basetemp", str(Path(tmp) / "pytest"),
             *m.tests],
            cwd=copy, capture_output=True, text=True, check=False, env=env,
        )
        return "killed" if done.returncode != 0 else "SURVIVED"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--python", default=sys.executable)
    args = parser.parse_args()
    if args.list:
        for m in MUTANTS:
            print(f"{m.name}  [{m.file}]")
        return 0
    # Sanity: every test set must pass on the unmodified copy, or "killed" would mean nothing.
    for tests in sorted({m.tests for m in MUTANTS}):
        if run_mutant(Mutant("baseline", MUTANTS[0].file, MUTANTS[0].old, "", tests), args.python,
                      apply=False) != "SURVIVED":
            print(f"baseline run fails for {' '.join(tests)}: fix the tests first")
            return 2
    survived = 0
    for m in MUTANTS:
        status = run_mutant(m, args.python)
        survived += status != "killed"
        print(f"{status:9} {m.name}")
    print(f"{len(MUTANTS) - survived}/{len(MUTANTS)} mutants killed")
    return 0 if survived == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
