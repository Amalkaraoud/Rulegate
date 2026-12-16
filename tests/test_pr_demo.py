"""tools/pr_demo.py: every pull-request scenario reaches its verdict, with every report format."""

import importlib.util
import json
import subprocess
import sys

from conftest import ROOT

_spec = importlib.util.spec_from_file_location("pr_demo", ROOT / "tools" / "pr_demo.py")
pr_demo = importlib.util.module_from_spec(_spec)
sys.modules["pr_demo"] = pr_demo  # dataclasses look their module up there
_spec.loader.exec_module(pr_demo)


def test_pr_demo_scenarios(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))  # no user Git configuration
    out = tmp_path / "pr demo"
    assert pr_demo.run(out) == 0
    rows = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    got = {r["scenario"]: (r["verdict"], r["exit_code"], r["merge_allowed_if_required"]) for r in rows}
    assert got == {
        "0-pass-no-rule-change": ("PASS", 0, True),
        "1-pass-rename-and-tighten": ("PASS", 0, True),
        "2-fail-lost-detection": ("FAIL", 1, False),
        "2b-fail-then-fixed": ("FAIL", 1, False),
        "2b-fail-then-fixed/after-fix": ("PASS", 0, True),
        "2c-fail-excessive-noise": ("FAIL", 1, False),
        "3-error-syntax": ("ERROR", 2, False),
        "4-inconclusive-new-rule": ("INCONCLUSIVE", 3, False),
        "4b-fail-new-silent-rule": ("FAIL", 1, False),
        "5a-noise-strict": ("INCONCLUSIVE", 3, False),
        "5b-noise-fail": ("INCONCLUSIVE", 1, False),
        "5c-noise-warn": ("INCONCLUSIVE", 0, True),
        "6a-fail-delete-gated-rule": ("FAIL", 1, False),
        "6b-fail-disable-by-rename": ("FAIL", 1, False),
        "6c-fail-retire-by-status": ("FAIL", 1, False),
        "7-fail-relax-own-gate": ("FAIL", 1, False),
    }
    relaxed = next(r for r in rows if r["scenario"].startswith("7-"))["rules"]
    assert [r["change"] for r in relaxed] == ["gate inputs", "modified"]
    renamed = next(r for r in rows if r["scenario"].startswith("1-"))["rules"]
    assert renamed[0]["change"] == "renamed" and renamed[0]["old_path"] == "lsass.yml"
    for ext in ("md", "json", "html", "sarif"):
        assert (out / "reports" / "2-fail-lost-detection" / f"compare-lsass.{ext}").exists()
    assert (out / "reports" / "6a-fail-delete-gated-rule" / "ci-summary.md").exists()
    # A pull request that changes no rule still leaves a report, so a required check is explained.
    nothing = json.loads((out / "reports" / "0-pass-no-rule-change" / "ci-summary.json").read_text(encoding="utf-8"))
    assert nothing["nothing_to_gate"] and nothing["rules"] == [] and nothing["exit_code"] == 0
    log = subprocess.run(["git", "-C", str(out / "detection-repo"), "log", "--all", "--format=%an <%ae>"],
                         capture_output=True, text=True, check=True).stdout.split("\n")
    assert {line for line in log if line} == {"RuleGate Demo <demo@example.invalid>"}  # fictitious identity


def test_pr_demo_refuses_a_non_empty_folder(tmp_path):
    (tmp_path / "x").write_text("keep", encoding="utf-8")
    try:
        pr_demo.run(tmp_path)
    except SystemExit as exc:
        assert "not empty" in str(exc)
    else:
        raise AssertionError("a non-empty folder was reused")
