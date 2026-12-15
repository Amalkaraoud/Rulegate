"""Single test run log (protocol 7.3), on synthetic benign corpora and a throwaway Git repo."""

import json
import subprocess

import pytest
import yaml
from benign_factory import benign_events, config, write_corpus, write_rule

import rulegate.testrun as testrun
from rulegate.__main__ import main
from rulegate.evaluate import evaluate as real_evaluate
from rulegate.testrun import (
    ABORTED,
    FINAL,
    INTERRUPTED,
    TestRunError,
    TestRunLogError,
    config_fingerprint,
    read_log,
    run_test_evaluation,
    runs,
)

SELECTION = "    TargetImage|endswith: '\\lsass.exe'\n    GrantedAccess: '0x1010'\n"


def git(repo, *args):
    """Git in the throwaway test repo only (identity and signing set per command)."""
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                    "-c", "commit.gpgsign=false", "-c", "core.hooksPath=", *args],
                   check=True, capture_output=True)


def fp_only_evaluate(cfg):
    """The real evaluation with recall forced to PASS: these tests have no attack data,
    and the recall gate is covered elsewhere."""
    ev = real_evaluate(cfg)
    for rule in ev["rules"]:
        rule["by_source"]["public_attack"] = {"recall_display": "3/3 (100.0%)", "recall_status": "PASS"}
    from rulegate.evaluate import compute_exit_code
    ev["exit_code"] = compute_exit_code(ev["rules"])
    return ev


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    gating, reference = root / "rules" / "gating", root / "rules" / "reference"
    write_rule(gating, "gate.yml", SELECTION)
    write_rule(reference, "ref.yml", "    TargetImage|endswith: '\\lsass.exe'\n")
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "rules")
    return root, gating, reference


def make_cfg(tmp_path, repo, matches=8, n=15_000, corpus_id="t"):
    _, gating, reference = repo
    folder = tmp_path / corpus_id
    folder.mkdir(exist_ok=True)
    manifest = write_corpus(folder, [{"id": corpus_id, "split": "test", "events": benign_events(n, matches=matches)}])
    return config(manifest, gating, reference)


def head(root):
    return subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                          capture_output=True, text=True, check=True).stdout.strip()


# --- final run ---------------------------------------------------------------------------------

def test_final_run_records_provenance_fingerprints_n_results_and_exit_code(tmp_path, repo):
    cfg = make_cfg(tmp_path, repo, matches=8)
    log = tmp_path / "log.jsonl"
    completed, ev = run_test_evaluation(cfg, log, evaluate_fn=fp_only_evaluate)
    started, done = read_log(log)

    assert started["record"] == "started" and done["record"] == "completed"
    assert started["run_id"] == done["run_id"] == completed["run_id"]
    assert started["head_commit"] == head(repo[0])
    assert [(r["file"], r["role"]) for r in started["rules"]] == [
        ("rules/gating/gate.yml", "gating"), ("rules/reference/ref.yml", "reference")]
    for r in started["rules"]:
        assert r["last_commit"] == head(repo[0]) and len(r["sha256"]) == 64
    assert len(started["corpus_sha256"]) == 64
    assert started["config_sha256"] == config_fingerprint(cfg)
    assert started["test_datasets"][0]["id"] == "t"

    assert done["n_eligible"] == 15_000
    gate = next(r for r in done["results"] if r["role"] == "gating")
    ref = next(r for r in done["results"] if r["role"] == "reference")
    assert (gate["fp_status"], gate["fp_alerts"]) == ("FAIL", 8)
    assert ref["fp_status"] == "FAIL"
    assert done["exit_code"] == 1 and ev["exit_code"] == 1

    [run] = runs(log)
    assert run["status"] == FINAL
    text = log.read_text(encoding="utf-8")
    assert str(tmp_path) not in text and str(tmp_path).replace("\\", "\\\\") not in text  # no local path


def test_pass_run_has_exit_code_0(tmp_path, repo):
    completed, _ = run_test_evaluation(make_cfg(tmp_path, repo, matches=0), tmp_path / "log.jsonl",
                                       evaluate_fn=fp_only_evaluate)
    gate = next(r for r in completed["results"] if r["role"] == "gating")
    assert gate["fp_status"] == "PASS" and gate["fp_per_10k"] == 0.0
    assert completed["exit_code"] == 0


# --- interrupted and aborted runs are not verdicts ---------------------------------------------

def test_started_record_is_on_disk_before_the_first_measurement(tmp_path, repo):
    """When the measurement starts, the log already holds `started` for this run, read
    back from disk: a run killed during the measurement stays identifiable."""
    cfg, log = make_cfg(tmp_path, repo), tmp_path / "log.jsonl"
    seen = []

    def measure(cfg):
        if not seen:  # first call to the measurement
            on_disk = [json.loads(line) for line in log.read_bytes().splitlines()]
            seen.append(on_disk)
        return fp_only_evaluate(cfg)

    completed, _ = run_test_evaluation(cfg, log, evaluate_fn=measure)
    [on_disk] = seen
    assert [r["record"] for r in on_disk] == ["started"]
    assert on_disk[0]["run_id"] == completed["run_id"]


def test_exception_during_measurement_is_recorded_as_aborted(tmp_path, repo):
    cfg, log = make_cfg(tmp_path, repo), tmp_path / "log.jsonl"

    def boom(cfg):
        raise RuntimeError("disk error")

    with pytest.raises(RuntimeError):
        run_test_evaluation(cfg, log, evaluate_fn=boom)
    started, aborted = read_log(log)
    assert aborted == {"record": "aborted", "run_id": started["run_id"], "at": aborted["at"],
                       "reason": "RuntimeError", "prev": aborted["prev"]}
    [run] = runs(log)
    assert run["status"] == ABORTED and "completed" not in run


def test_ctrl_c_is_recorded_as_aborted(tmp_path, repo):
    cfg, log = make_cfg(tmp_path, repo), tmp_path / "log.jsonl"

    def interrupt(cfg):
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        run_test_evaluation(cfg, log, evaluate_fn=interrupt)
    assert [r["status"] for r in runs(log)] == [ABORTED]


def test_killed_process_leaves_an_interrupted_run(tmp_path, repo, monkeypatch):
    """A hard kill writes nothing after `started`: simulate by failing the second append."""
    cfg, log = make_cfg(tmp_path, repo), tmp_path / "log.jsonl"
    real_append, calls = testrun._append, []

    def append_then_die(path, record):
        calls.append(record["record"])
        if len(calls) > 1:
            raise SystemExit("killed")  # nothing after `started` reaches the log
        real_append(path, record)

    monkeypatch.setattr(testrun, "_append", append_then_die)
    with pytest.raises(SystemExit):
        run_test_evaluation(cfg, log, evaluate_fn=fp_only_evaluate)
    [run] = runs(log)
    assert run["status"] == INTERRUPTED and "completed" not in run


def test_retry_after_interruption_with_same_rules_is_allowed_and_linked(tmp_path, repo):
    cfg, log = make_cfg(tmp_path, repo), tmp_path / "log.jsonl"
    with pytest.raises(KeyboardInterrupt):
        run_test_evaluation(cfg, log, evaluate_fn=lambda c: (_ for _ in ()).throw(KeyboardInterrupt()))
    _completed, ev = run_test_evaluation(cfg, log, evaluate_fn=fp_only_evaluate)
    first, second = runs(log)
    assert (first["status"], second["status"]) == (ABORTED, FINAL)
    assert second["started"]["retry_of"] == [first["run_id"]]
    assert ev["test_run"]["retry_of"] == [first["run_id"]]


def test_retry_after_interruption_with_changed_rule_is_refused(tmp_path, repo):
    root, gating, _ = repo
    cfg, log = make_cfg(tmp_path, repo), tmp_path / "log.jsonl"
    with pytest.raises(KeyboardInterrupt):
        run_test_evaluation(cfg, log, evaluate_fn=lambda c: (_ for _ in ()).throw(KeyboardInterrupt()))
    (gating / "gate.yml").write_text((gating / "gate.yml").read_text() + "level: high\n")
    git(root, "commit", "-q", "-am", "tune")
    size = log.stat().st_size
    with pytest.raises(TestRunError, match="spent"):
        run_test_evaluation(cfg, log, evaluate_fn=fp_only_evaluate)
    assert log.stat().st_size == size  # refused before any record


# --- sealing ---------------------------------------------------------------------------------------

def test_second_run_on_a_corpus_with_a_final_verdict_is_refused(tmp_path, repo):
    cfg, log = make_cfg(tmp_path, repo), tmp_path / "log.jsonl"
    run_test_evaluation(cfg, log, evaluate_fn=fp_only_evaluate)
    with pytest.raises(TestRunError, match="spent"):
        run_test_evaluation(cfg, log, evaluate_fn=fp_only_evaluate)
    assert [r["status"] for r in runs(log)] == [FINAL]


def test_a_fresh_test_collection_can_be_evaluated(tmp_path, repo):
    log = tmp_path / "log.jsonl"
    run_test_evaluation(make_cfg(tmp_path, repo, corpus_id="period1"), log, evaluate_fn=fp_only_evaluate)
    run_test_evaluation(make_cfg(tmp_path, repo, corpus_id="period2", n=15_003), log,
                        evaluate_fn=fp_only_evaluate)
    first, second = runs(log)
    assert first["started"]["corpus_sha256"] != second["started"]["corpus_sha256"]
    assert [first["status"], second["status"]] == [FINAL, FINAL]


@pytest.mark.parametrize("change", ["modified", "untracked"])
def test_uncommitted_rule_is_refused_before_any_record(tmp_path, repo, change):
    _root, gating, _ = repo
    if change == "modified":
        (gating / "gate.yml").write_text((gating / "gate.yml").read_text() + "level: high\n")
    else:
        write_rule(gating, "new.yml", SELECTION)
    log = tmp_path / "log.jsonl"
    measured = []

    def measure(cfg):
        measured.append(True)
        return fp_only_evaluate(cfg)

    with pytest.raises(TestRunError):  # refused, whatever the wording of the reason
        run_test_evaluation(make_cfg(tmp_path, repo), log, evaluate_fn=measure)
    assert measured == []        # refused before any measurement
    assert not log.exists()      # and no log entry


def test_no_benign_test_corpus_is_refused(tmp_path, repo):
    _, gating, reference = repo
    log = tmp_path / "log.jsonl"
    with pytest.raises(TestRunError, match="no benign test dataset"):
        run_test_evaluation(config(None, gating, reference), log, evaluate_fn=fp_only_evaluate)
    assert not log.exists()


def test_config_fingerprint_tracks_verdict_settings_only(tmp_path, repo):
    cfg = make_cfg(tmp_path, repo)
    moved = dict(cfg, cache_dir="elsewhere", rules={"gating": "x", "reference": "y"})
    assert config_fingerprint(moved) == config_fingerprint(cfg)
    stricter = dict(cfg, thresholds=dict(cfg["thresholds"], fp_per_10k_max=1))
    assert config_fingerprint(stricter) != config_fingerprint(cfg)


# --- log integrity -------------------------------------------------------------------------------------

def test_edited_record_breaks_the_hash_chain(tmp_path, repo):
    log = tmp_path / "log.jsonl"
    run_test_evaluation(make_cfg(tmp_path, repo), log, evaluate_fn=fp_only_evaluate)
    lines = log.read_text(encoding="utf-8").splitlines()
    first = json.loads(lines[0])
    first["corpus_sha256"] = "0" * 64
    log.write_text(json.dumps(first, sort_keys=True) + "\n" + lines[1] + "\n", encoding="utf-8")
    with pytest.raises(TestRunLogError, match="hash chain broken"):
        runs(log)


def test_partial_last_line_blocks_new_runs(tmp_path, repo):
    log = tmp_path / "log.jsonl"
    log.write_text('{"record": "started", "run_id": "x"', encoding="utf-8")
    with pytest.raises(TestRunLogError, match="partial record"):
        run_test_evaluation(make_cfg(tmp_path, repo), log, evaluate_fn=fp_only_evaluate)


# --- CLI ---------------------------------------------------------------------------------------------------

def test_cli_results_only_after_the_completed_record(tmp_path, repo, monkeypatch, capsys):
    cfg = make_cfg(tmp_path, repo, matches=8)
    cfg_file, log, report = tmp_path / "rulegate.yaml", tmp_path / "log.jsonl", tmp_path / "out" / "run.md"
    cfg_file.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    monkeypatch.setattr(testrun, "evaluate", fp_only_evaluate)
    code = main(["--config", str(cfg_file), "test-run", "--log", str(log), "--report", str(report)])
    out = capsys.readouterr().out
    assert code == 1
    assert "recorded as final" in out and "Single test run" in out
    assert "final verdict" in report.read_text(encoding="utf-8")
    assert main(["--config", str(cfg_file), "test-log", "--log", str(log)]) == 0
    assert FINAL in capsys.readouterr().out
    # A second attempt is refused with exit code 2 and no new record.
    assert main(["--config", str(cfg_file), "test-run", "--log", str(log)]) == 2
    assert "spent" in capsys.readouterr().err
    assert len(read_log(log)) == 2


def test_cli_ctrl_c_gives_130_and_no_verdict(tmp_path, repo, monkeypatch, capsys):
    cfg = make_cfg(tmp_path, repo)
    cfg_file, log = tmp_path / "rulegate.yaml", tmp_path / "log.jsonl"
    cfg_file.write_text(yaml.safe_dump(cfg), encoding="utf-8")

    def interrupt(cfg):
        raise KeyboardInterrupt

    monkeypatch.setattr(testrun, "evaluate", interrupt)
    assert main(["--config", str(cfg_file), "test-run", "--log", str(log)]) == 130
    captured = capsys.readouterr()
    assert "no verdict" in captured.err and "Gate:" not in captured.out
    assert [r["status"] for r in runs(log)] == [ABORTED]


def test_a_log_record_without_run_id_is_refused(tmp_path):
    from rulegate.testrun import TestRunLogError, _append, runs
    log = tmp_path / "runs.jsonl"
    _append(log, {"record": "started", "at": "x"})  # a well-chained record that lacks run_id
    with pytest.raises(TestRunLogError, match="has no run_id"):
        runs(log)
