"""Pull-request demonstration on SYNTHETIC data: rule changes gated by `rulegate ci`, one per branch.

It builds a throwaway detection repository (Git, branch `main`) from the `rulegate demo` data,
makes one branch per scenario, runs `rulegate ci --base-ref main` on each, writes the reports
(Markdown, JSON, HTML, SARIF, ci-summary) and checks that each scenario reached its expected
verdict. Nothing is pushed and nothing leaves the output folder.

    python tools/pr_demo.py --out rulegate-pr-demo
    python tools/pr_demo.py --out rulegate-pr-demo --my-git-identity   # commits use your Git config

Without --my-git-identity the commits use a fictitious identity and are not signed (the
repository is synthetic and local). With it, no identity or signing option is passed to Git, so
your own configuration applies, signing included. Use that before publishing the repository.
Exit code 0 when every scenario reached its expected verdict, 2 otherwise.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import yaml

from rulegate import demo
from rulegate.cli import main as rulegate_main

ROOT = Path(__file__).resolve().parents[1]
FICTIVE = ["-c", "user.name=RuleGate Demo", "-c", "user.email=demo@example.invalid", "-c", "commit.gpgsign=false"]
BROKEN_YAML = "title: Broken rule\ndetection:\n  selection:\n    TargetImage|endswith: '\\lsass.exe\n  condition: [\n"


@dataclass(frozen=True)
class Scenario:
    slug: str
    story: str
    change: Callable[[Repo, Path], None]
    expected: str
    policy: str = "strict"


class Repo:
    def __init__(self, path: Path, fictive: bool) -> None:
        self.path = path
        self.base = ["git", "-C", str(path), *(FICTIVE if fictive else [])]

    def git(self, *args: str) -> str:
        done = subprocess.run([*self.base, *args], capture_output=True, text=True, check=False)
        if done.returncode != 0:
            raise RuntimeError(f"git {' '.join(args)} failed: {done.stderr.strip()}")
        return done.stdout

    def write(self, rel: str, text: str) -> None:
        target = self.path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")


def _rule(data: Path, name: str) -> str:
    return (data / "rules" / f"{name}.yml").read_text(encoding="utf-8")


def _new_rule(data: Path) -> str:
    """A second rule with its own id and title (a new detection, not a copy of an existing one)."""
    text = _rule(data, "tighten-backup-agent")
    return (text.replace("6b1f0d55-0c7e-4f1e-9d0a-5d3c1c0de000", "6b1f0d55-0c7e-4f1e-9d0a-5d3c1c0de0ff")
            .replace("(backup agent filtered)", "(new rule, quiet on benign data)"))


def _rename_and_tighten(r: Repo, d: Path) -> None:
    r.git("mv", "rules/lsass.yml", "rules/lsass_credential_masks.yml")
    r.write("rules/lsass_credential_masks.yml", _rule(d, "tighten-backup-agent"))


def _drop_mask(r: Repo, d: Path) -> None:
    r.write("rules/lsass.yml", _rule(d, "drop-full-access-mask"))


def _break_yaml(r: Repo, d: Path) -> None:
    r.write("rules/lsass.yml", BROKEN_YAML)


def _add_rule(r: Repo, d: Path) -> None:
    r.write("rules/lsass_new_detection.yml", _new_rule(d))


def _broaden(r: Repo, d: Path) -> None:
    r.write("rules/lsass.yml", _rule(d, "broaden-new-benign-alerts"))


def _delete(r: Repo, d: Path) -> None:
    r.git("rm", "-q", "rules/lsass_copy.yml")


def _disable(r: Repo, d: Path) -> None:
    r.git("mv", "rules/lsass_copy.yml", "rules/lsass_copy.yml.disabled")


def _relax_own_gate(r: Repo, d: Path) -> None:
    _drop_mask(r, d)
    cfg = yaml.safe_load((r.path / "rulegate.yaml").read_text(encoding="utf-8"))
    cfg["gate"] = {**(cfg.get("gate") or {}), "regression": {"max_lost": 5}}
    r.write("rulegate.yaml", yaml.safe_dump(cfg, sort_keys=False))


SCENARIOS = (
    Scenario("1-pass-rename-and-tighten",
             "Rename lsass.yml and filter the backup agent: no detection lost, no new benign alert",
             _rename_and_tighten, "PASS"),
    Scenario("2-fail-lost-detection", "Drop the full-access mask: the procdump scenario is no longer detected",
             _drop_mask, "FAIL"),
    Scenario("3-error-syntax", "Break the YAML of a gated rule", _break_yaml, "ERROR"),
    Scenario("4-inconclusive-new-rule",
             "Add a new rule: judged on its own evidence, which synthetic data cannot provide", _add_rule,
             "INCONCLUSIVE"),
    Scenario("5a-noise-strict", "Broaden the rule: 2 new alerts on benign data, policy strict", _broaden,
             "INCONCLUSIVE"),
    Scenario("5b-noise-fail", "Same change, policy fail", _broaden, "INCONCLUSIVE", "fail"),
    Scenario("5c-noise-warn", "Same change, policy warn", _broaden, "INCONCLUSIVE", "warn"),
    Scenario("6a-fail-delete-gated-rule", "Delete a gated rule", _delete, "FAIL"),
    Scenario("6b-fail-disable-by-rename", "Rename a gated rule to lsass_copy.yml.disabled", _disable, "FAIL"),
    Scenario("7-fail-relax-own-gate",
             "Lose a detection and raise regression.max_lost in rulegate.yaml in the same change",
             _relax_own_gate, "FAIL"),
)

POLICY_EXIT = {"strict": {"INCONCLUSIVE": 3}, "fail": {"INCONCLUSIVE": 1}, "warn": {"INCONCLUSIVE": 0}}


def expected_exit(verdict: str, policy: str) -> int:
    return POLICY_EXIT[policy].get(verdict, {"PASS": 0, "FAIL": 1, "ERROR": 2}.get(verdict, 2))


def build_repo(out: Path, fictive: bool) -> Repo:
    data = out / "data"
    cfg_path = demo.build_data(data)
    demo._fetch_all(yaml.safe_load(cfg_path.read_text(encoding="utf-8")))
    repo = Repo(out / "detection-repo", fictive)
    repo.path.mkdir(parents=True)
    repo.git("init", "-q", "-b", "main")
    base = _rule(data, "baseline")
    repo.write("rules/lsass.yml", base)
    repo.write("rules/lsass_copy.yml", base.replace("de000", "de001").replace(
        "Credential-Dumping Masks", "Credential-Dumping Masks (second gated rule)"))
    # The gate configuration lives in the repository, as in a real detection repository, so a
    # change can try to relax it (scenario 7). It names this machine's data folder: local only.
    repo.write("rulegate.yaml", cfg_path.read_text(encoding="utf-8"))
    repo.write(".github/workflows/rulegate.yml",
               (ROOT / "examples" / "rulegate-pull-request.yml").read_text(encoding="utf-8"))
    repo.write("README.md", "# Synthetic detection repository for the RuleGate pull-request demo\n\n"
               f"{demo.SYNTHETIC_NOTE}\n")
    repo.git("add", "-A")
    repo.git("commit", "-q", "-m", "chore: synthetic detection repository for the demo")
    return repo


def run_ci(repo: Repo, reports: Path, policy: str) -> tuple[int, str]:
    argv = ["--config", str(repo.path / "rulegate.yaml"), "ci", "--base-ref", "main", "--repo", str(repo.path),
            "--rules-dir", str(repo.path / "rules"), "--report-dir", str(reports),
            "--format", "md,json,html,sarif", "--inconclusive-policy", policy]
    stdout, stderr = io.StringIO(), io.StringIO()
    previous = os.environ.get("SOURCE_DATE_EPOCH")
    os.environ["SOURCE_DATE_EPOCH"] = demo.DEMO_EPOCH
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = rulegate_main(argv)
    finally:
        if previous is None:
            os.environ.pop("SOURCE_DATE_EPOCH", None)
        else:
            os.environ["SOURCE_DATE_EPOCH"] = previous
    return code, (stdout.getvalue() + stderr.getvalue()).strip()


def run(out: Path, fictive: bool = True) -> int:
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"{out} is not empty: choose a new folder")
    repo = build_repo(out, fictive)
    rows = []
    for s in SCENARIOS:
        repo.git("checkout", "-q", "-b", f"pr/{s.slug}", "main")
        s.change(repo, out / "data")
        repo.git("add", "-A")
        repo.git("commit", "-q", "-m", f"demo: {s.story}")
        reports = out / "reports" / s.slug
        code, log = run_ci(repo, reports, s.policy)
        summary = json.loads((reports / "ci-summary.json").read_text(encoding="utf-8"))
        verdict = str(summary["verdict"])  # the gate's verdict; the exit code depends on the policy
        want = expected_exit(s.expected, s.policy)
        rows.append({"scenario": s.slug, "story": s.story, "policy": s.policy, "expected": s.expected,
                     "verdict": verdict, "exit_code": code, "expected_exit": want,
                     "ok": verdict == s.expected and code == want,
                     "merge_allowed_if_required": code == 0,
                     "rules": summary["rules"], "log": log})
        repo.git("checkout", "-q", "main")
    _write_summary(out, rows)
    return 0 if all(r["ok"] for r in rows) else 2


def _write_summary(out: Path, rows: list[dict[str, object]]) -> None:
    lines = ["# RuleGate pull-request demo (SYNTHETIC DATA)", "", f"> {demo.SYNTHETIC_NOTE}", "",
             ("Each row is one branch of `detection-repo`, gated by `rulegate ci --base-ref main`. "
              "\"Merge\" is what happens when the RuleGate job is a required status check "
              "(docs/BRANCH_PROTECTION.md): only exit code 0 lets the pull request merge."), "",
             "| Branch | Change | Policy | Expected | Got | Exit | Merge |", "|---|---|---|---|---|---:|---|"]
    for r in rows:
        mark = "" if r["ok"] else " (UNEXPECTED)"
        lines.append(f"| pr/{r['scenario']} | {r['story']} | {r['policy']} | {r['expected']} | {r['verdict']}{mark} "
                     f"| {r['exit_code']} | {'allowed' if r['merge_allowed_if_required'] else 'blocked'} |")
    lines += ["", ("Reports per branch: `reports/<branch>/` (ci-summary.md and .json, and for every compared "
                   "rule compare-<rule>.md, .json, .html, .sarif)."), ""]
    (out / "SUMMARY.md").write_text("\n".join(lines), encoding="utf-8", newline="\n")
    (out / "summary.json").write_text(json.dumps(rows, indent=2, sort_keys=True) + "\n", encoding="utf-8",
                                      newline="\n")
    print("\n".join(lines))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default="rulegate-pr-demo", help="new or empty output folder")
    parser.add_argument("--my-git-identity", action="store_true",
                        help="use your own Git identity and signing settings for the demo commits")
    args = parser.parse_args(argv)
    if shutil.which("git") is None:
        print("error: git not found", file=sys.stderr)
        return 2
    return run(Path(args.out), fictive=not args.my_git_identity)


if __name__ == "__main__":
    sys.exit(main())
