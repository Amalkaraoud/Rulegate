"""tools/benign_breakdown.py: alerts of two rule versions by split and source process."""

import collections
import importlib.util
import sys

import pytest
from conftest import ROOT

_spec = importlib.util.spec_from_file_location("benign_breakdown", ROOT / "tools" / "benign_breakdown.py")
bb = importlib.util.module_from_spec(_spec)
sys.modules["benign_breakdown"] = bb
_spec.loader.exec_module(bb)


def test_process_name_is_the_lower_case_file_name():
    assert bb.process({"SourceImage": "C:\\Windows\\System32\\MsiExec.exe"}) == "msiexec.exe"
    assert bb.process({"SourceImage": "/usr/bin/x"}) == "x"
    assert bb.process({}) == "(none)"


def test_render_traces_a_total_to_its_processes():
    result = {"dev": {"events": 10, "baseline": collections.Counter({"a.exe": 6, "b.exe": 2, "c.exe": 1}),
                      "candidate": collections.Counter({"b.exe": 2, "c.exe": 1})}}
    text = bb.render(result, top=2)
    assert "## dev: 10 events, baseline 9 alerts, candidate 3" in text
    assert "| a.exe | 6 | 0 | -6 | 66.67 % |" in text
    assert "| 1 other processes | 1 | 1 | +0 | |" in text


@pytest.mark.skipif(not (ROOT / ".git").exists(), reason="needs the repository's Git history")
def test_missing_baseline_is_an_error(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(ROOT)
    assert bb.main(["--baseline-ref", "HEAD", "--rule", "rules/no-such-rule.yml"]) == 2
    assert "does not exist at HEAD" in capsys.readouterr().err


def test_public_breakdown_matches_the_published_totals(monkeypatch):
    if not (ROOT / "data" / "cache" / "public" / "prepared").is_dir():
        pytest.skip("run `rulegate datasets fetch` and `prepare` first")
    monkeypatch.chdir(ROOT)
    import yaml
    cfg = yaml.safe_load((ROOT / "rulegate.yaml").read_text(encoding="utf-8"))
    rule = ROOT / "rules" / "rulegate" / "lsass_suspicious_access.yml"
    result = bb.breakdown(cfg, rule, rule)
    assert {s: (d["events"], sum(d["candidate"].values())) for s, d in result.items()} == {
        "dev": (236, 26), "test": (7401, 6261)}


def test_outside_a_git_work_tree_is_an_error_not_a_crash(tmp_path, monkeypatch, capsys):
    # Found by running the suite on an extracted copy: GateError escaped as a traceback.
    monkeypatch.chdir(tmp_path)
    assert bb.main(["--config", str(ROOT / "rulegate.yaml"), "--baseline-ref", "HEAD",
                    "--rule", "rules/x.yml"]) == 2
    assert "not a Git work tree" in capsys.readouterr().err
