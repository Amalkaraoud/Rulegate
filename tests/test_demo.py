"""The demonstration is deterministic and checks its own outcome."""

import json

from rulegate import demo


def test_demo_reaches_every_expected_verdict_and_is_reproducible(tmp_path, capsys):
    out = tmp_path / "demo out"
    assert demo.run_demo(out) == 0
    first = {p.name: p.read_bytes() for p in (out / "reports").iterdir()}
    assert demo.run_demo(out) == 0
    assert {p.name: p.read_bytes() for p in (out / "reports").iterdir()} == first
    text = (out / "SUMMARY.md").read_text(encoding="utf-8")
    assert text.startswith("# RuleGate demo (SYNTHETIC DATA)") and "UNEXPECTED" not in text
    verdicts = {name: json.loads(first[f"{name}.json"])["verdict"] for name in
                ("tighten-backup-agent", "drop-full-access-mask", "field-name-typo",
                 "broaden-new-benign-alerts", "broaden-labelled-background")}
    assert verdicts == {"tighten-backup-agent": "PASS", "drop-full-access-mask": "FAIL",
                        "field-name-typo": "ERROR", "broaden-new-benign-alerts": "INCONCLUSIVE",
                        "broaden-labelled-background": "FAIL"}
    assert json.loads(first["tighten-backup-agent.json"])["generated_at"] == "2026-01-05T08:00:00Z"
    capsys.readouterr()


def test_demo_reports_an_unexpected_outcome(tmp_path, monkeypatch, capsys):
    wrong = [demo.Case(c.name, c.story, c.candidate, "PASS", 0) for c in demo.CASES]
    monkeypatch.setattr(demo, "CASES", wrong)
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "5")
    assert demo.run_demo(tmp_path / "d") == 2
    assert "demo FAILED" in capsys.readouterr().out
    import os
    assert os.environ["SOURCE_DATE_EPOCH"] == "5"  # restored
