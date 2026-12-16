"""Command line: exit codes, report files, dataset commands. Runs on synthetic demo data
and a local file:// mirror; nothing is downloaded."""

import hashlib
import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
import yaml
from conftest import ROOT

from rulegate import __version__, cli, demo
from rulegate.cli import main


@pytest.fixture
def demo_dir(tmp_path):
    out = tmp_path / "demo dir"
    cfg_path = demo.build_data(out)
    cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    cfg["rules"] = {"gating": (out / "gating").as_posix()}
    (out / "gating").mkdir()
    (out / "gating" / "baseline.yml").write_text((out / "rules" / "baseline.yml").read_text())
    cfg_path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    assert main(["--config", str(cfg_path), "datasets", "fetch", "--attack-only"]) == 0
    return out, cfg_path


def run(cfg_path, *args):
    return main(["--config", str(cfg_path), *args])


def test_version_and_help(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0 and capsys.readouterr().out.strip() == f"rulegate {__version__}"
    with pytest.raises(SystemExit):
        main(["--help"])
    assert "0 PASS, 1 FAIL, 2 ERROR, 3 INCONCLUSIVE" in capsys.readouterr().out


def test_module_entry_point():
    done = subprocess.run([sys.executable, "-m", "rulegate", "--version"], capture_output=True, text=True,
                          check=False, cwd=ROOT)
    assert done.returncode == 0 and done.stdout.strip() == f"rulegate {__version__}"


def test_compare_exit_codes_and_reports(demo_dir, capsys, monkeypatch, tmp_path):
    out, cfg = demo_dir
    rules = out / "rules"
    base = str(rules / "baseline.yml")
    expected = {"tighten-backup-agent": 0, "drop-full-access-mask": 1, "field-name-typo": 2,
                "broaden-new-benign-alerts": 3}
    for name, code in expected.items():
        assert run(cfg, "compare", "--baseline", base, "--candidate", str(rules / f"{name}.yml")) == code
    capsys.readouterr()
    assert run(cfg, "compare", "--baseline", base, "--candidate", str(rules / "broaden-new-benign-alerts.yml"),
               "--inconclusive-policy", "warn", "--json") == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "INCONCLUSIVE"
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    assert run(cfg, "compare", "--baseline", base, "--candidate", str(rules / "drop-full-access-mask.yml"),
               "--report-dir", str(tmp_path / "reports"), "--format", "md,json,sarif", "--github-summary") == 1
    assert sorted(p.name for p in (tmp_path / "reports").iterdir()) == ["compare.json", "compare.md",
                                                                        "compare.sarif"]
    assert summary.read_text().startswith("### RuleGate: FAIL")
    # report: re-render a saved JSON result
    saved = tmp_path / "reports" / "compare.json"
    assert run(cfg, "report", str(saved), "--format", "html", "--out", str(tmp_path / "r.html")) == 0
    assert "<!DOCTYPE html>" in (tmp_path / "r.html").read_text()
    capsys.readouterr()
    assert run(cfg, "report", str(saved), "--format", "summary") == 0
    assert "RuleGate: FAIL" in capsys.readouterr().out
    bad = tmp_path / "old.json"
    bad.write_text(json.dumps({"schema": "x"}))
    assert run(cfg, "report", str(bad), "--format", "md") == 2


def test_invalid_baseline_is_an_error_in_every_report_format(demo_dir, capsys, monkeypatch, tmp_path):
    """v0.3.0: an invalid baseline and a silent candidate gave PASS, exit 0, an empty SARIF file."""
    out, cfg = demo_dir
    silent = tmp_path / "silent.yml"
    silent.write_text((out / "rules" / "baseline.yml").read_text().replace("0x1fffff", "0xdeadbeef")
                      .replace("0x1010", "0xdeadbee0").replace("0x1410", "0xdeadbee1")
                      .replace("0x1438", "0xdeadbee2"), encoding="utf-8")
    bad = (out / "rules" / "field-name-typo.yml").as_posix()
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    reports = tmp_path / "reports"
    code = run(cfg, "compare", "--baseline", bad, "--candidate", str(silent), "--report-dir", str(reports),
               "--format", "md,json,html,sarif", "--github-summary")
    assert code == 2
    result = json.loads((reports / "compare.json").read_text(encoding="utf-8"))
    assert (result["verdict"], result["exit_code"], result["baseline_status"]) == ("ERROR", 2, "invalid")
    assert "**Verdict: ERROR** (exit code 2" in (reports / "compare.md").read_text(encoding="utf-8")
    assert '<span class="verdict">ERROR</span> exit code 2' in (reports / "compare.html").read_text(encoding="utf-8")
    sarif = json.loads((reports / "compare.sarif").read_text(encoding="utf-8"))["runs"][0]["results"]
    assert [(r["ruleId"], r["level"]) for r in sarif] == [("rulegate/baseline_validity", "error")]
    assert sarif[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == bad
    assert summary.read_text(encoding="utf-8").startswith("### RuleGate: ERROR")
    capsys.readouterr()


def test_compare_against_a_git_revision(demo_dir, tmp_path):
    out, cfg = demo_dir
    repo = tmp_path / "repo"
    repo.mkdir()
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
           "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    rule = repo / "rule.yml"
    rule.write_text((out / "rules" / "baseline.yml").read_text())
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "baseline"], check=True)
    rule.write_text((out / "rules" / "drop-full-access-mask.yml").read_text())
    assert run(cfg, "compare", "--candidate", str(rule), "--baseline-ref", "HEAD", "--repo", str(repo)) == 1


@pytest.mark.parametrize("args, message", [
    (["compare", "--candidate", "missing.yml", "--baseline", "x.yml"], "candidate rule"),
    (["compare", "--candidate", "{base}"], "exactly one of"),
    (["compare", "--candidate", "{base}", "--baseline", "nope.yml"], "baseline rule"),
    (["evaluate", "nope.yml"], "rule file nope.yml not found"),
    (["report", "{base}", "--format", "md"], "Expecting value"),
])
def test_user_errors_exit_2(demo_dir, capsys, args, message):
    out, cfg = demo_dir
    base = str(out / "rules" / "baseline.yml")
    assert run(cfg, *[a.replace("{base}", base) for a in args]) == 2
    assert message in capsys.readouterr().err


def test_missing_config_and_empty_gating_folder(tmp_path, capsys):
    assert main(["--config", str(tmp_path / "none.yaml"), "evaluate"]) == 2
    assert "not found" in capsys.readouterr().err
    cfg = tmp_path / "c.yaml"
    cfg.write_text(yaml.safe_dump({"rules": {"gating": str(tmp_path / "empty")}}))
    assert main(["--config", str(cfg), "evaluate"]) == 2
    assert "no rule found" in capsys.readouterr().err
    cfg.write_text("- a list\n")
    assert main(["--config", str(cfg), "evaluate"]) == 2
    assert "not a YAML mapping" in capsys.readouterr().err


def test_evaluate_default_gating_folder_and_dev(demo_dir, tmp_path):
    _out, cfg = demo_dir
    # Synthetic data: recall INCONCLUSIVE (missing evidence, 0.3: ERROR), false positives FAIL.
    assert run(cfg, "evaluate", "--report-dir", str(tmp_path / "r")) == 1
    assert (tmp_path / "r" / "evaluate.html").exists()
    assert run(cfg, "evaluate", "--dev") == 3  # no dev scenario: nothing to judge (0.3: ERROR)
    assert run(cfg, "evaluate", "--format", "pdf", "--report-dir", str(tmp_path / "x")) == 2


def test_validate(demo_dir, capsys):
    out, cfg = demo_dir
    assert run(cfg, "validate", str(out / "rules" / "baseline.yml")) == 0
    assert run(cfg, "validate", str(out / "rules" / "baseline.yml"), str(out / "rules" / "field-name-typo.yml"),
               str(out / "missing.yml")) == 2
    text = capsys.readouterr().out
    assert "OK     " in text and "GrantedAcess" in text and "file not found" in text
    case = out / "case.yml"
    case.write_text((out / "rules" / "baseline.yml").read_text().replace("GrantedAccess", "grantedaccess"))
    assert main(["--config", str(out / "absent.yaml"), "validate", str(case)]) == 0
    assert "field case differs" in capsys.readouterr().out


def test_doctor(demo_dir, tmp_path, capsys):
    _out, cfg = demo_dir
    assert run(cfg, "doctor") == 0
    text = capsys.readouterr().out
    assert "ok     pysigma" in text and "attack scenarios: 4 pinned, 4 in cache" in text
    assert main(["--config", str(tmp_path / "none.yaml"), "doctor"]) == 0
    assert "not found" in capsys.readouterr().out
    broken = tmp_path / "broken.yaml"
    broken.write_text(yaml.safe_dump({"gate": {"nope": 1}}))
    assert main(["--config", str(broken), "doctor"]) == 2
    assert "unknown gate setting" in capsys.readouterr().out


def test_doctor_reports_missing_packages(demo_dir, monkeypatch, capsys):
    _out, cfg = demo_dir
    from importlib import metadata
    real = metadata.version

    def fake(name):
        if name in ("pysigma", "evtx"):
            raise metadata.PackageNotFoundError(name)
        return real(name)
    monkeypatch.setattr(metadata, "version", fake)
    monkeypatch.setattr(cli.shutil, "which", lambda name: None)
    assert run(cfg, "doctor") == 2
    text = capsys.readouterr().out
    assert "ERROR  pysigma: not installed" in text and "pip install 'rulegate[evtx]'" in text


def _public_mirror(tmp_path):
    remote = tmp_path / "mirror"
    remote.mkdir()
    payload = (ROOT / "tests" / "fixtures" / "evtx" / "e2m-lsassy-comsvcs.evtx").read_bytes()
    archive = remote / "a.tgz"
    with tarfile.open(archive, "w:gz") as tf:
        info = tarfile.TarInfo("Microsoft-Windows-Sysmon%4Operational.evtx")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    (remote / "b.tgz").write_bytes(archive.read_bytes())
    sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    manifest = tmp_path / "public.yaml"
    manifest.write_text(yaml.safe_dump({
        "source": "fixture", "license": "CC0-1.0", "category": "presumed_benign", "base_url": remote.as_uri(),
        "member": "Microsoft-Windows-Sysmon%4Operational.evtx",
        "assets": [{"id": "a", "file": "a.tgz", "sha256": sha, "host": "FS03", "split": "test"},
                   {"id": "b", "file": "b.tgz", "sha256": sha, "host": "FS04", "split": "dev"}]}))
    return manifest


def test_dataset_commands(demo_dir, tmp_path, capsys):
    out, cfg_path = demo_dir
    cfg = yaml.safe_load(cfg_path.read_text())
    cfg["benign"]["public_manifests"] = [str(_public_mirror(tmp_path))]
    cfg["benign"]["public_cache_dir"] = str(tmp_path / "public cache")
    cfg_path.write_text(yaml.safe_dump(cfg))
    assert run(cfg_path, "datasets", "list") == 0
    listing = capsys.readouterr().out
    assert "demo-procdump-full-access" in listing and "fixture (CC0-1.0, presumed_benign" in listing
    assert run(cfg_path, "datasets", "size") == 0
    assert "benign archives" in capsys.readouterr().out
    assert run(cfg_path, "datasets", "verify") == 2  # benign archive not fetched yet
    assert run(cfg_path, "datasets", "fetch", "--split", "test") == 0
    assert run(cfg_path, "datasets", "verify", "--split", "test") == 0
    assert "pending    a: archive ok" in capsys.readouterr().out
    assert run(cfg_path, "datasets", "prepare", "--split", "test") == 0
    assert "prepared   a: 14 records, 1 eligible" in capsys.readouterr().out
    assert run(cfg_path, "datasets", "verify", "--split", "test") == 0
    assert "ok         a (prepared, 1 eligible events)" in capsys.readouterr().out
    assert run(cfg_path, "datasets", "prepare", "--split", "dev") == 2  # b was never fetched
    assert run(cfg_path, "datasets", "fetch") == 0
    assert run(cfg_path, "datasets", "prepare", "--delete-archives") == 0
    assert not (tmp_path / "public cache" / "archives" / "a.tgz").exists()
    (out / "cache" / "demo-comsvcs-minidump.jsonl").write_text("tampered")
    assert run(cfg_path, "datasets", "verify", "--attack-only") == 2
    assert "does not match its pin" in capsys.readouterr().err
    assert run(cfg_path, "fetch") == 0  # the v0.2 alias downloads a fresh, verified copy
    assert run(cfg_path, "datasets", "verify", "--attack-only") == 0


def test_demo_command(tmp_path, capsys):
    assert main(["demo", "--out", str(tmp_path / "demo out"), "--format", "md,json"]) == 0
    assert "demo OK" in capsys.readouterr().out
    assert (tmp_path / "demo out" / "reports" / "tighten-backup-agent.json").exists()


def test_unexpected_errors_and_interrupts_never_pass(monkeypatch, capsys):
    def boom(args):
        raise RuntimeError("disk on fire")

    def stop(args):
        raise KeyboardInterrupt
    monkeypatch.setitem(cli.COMMANDS, "doctor", boom)
    assert main(["doctor"]) == 2
    assert "RuntimeError: disk on fire" in capsys.readouterr().err
    monkeypatch.setitem(cli.COMMANDS, "doctor", stop)
    assert main(["doctor"]) == 130


def _git_repo(path, files):
    git = ["git", "-C", str(path), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
           "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    for name, text in files.items():
        (path / name).parent.mkdir(parents=True, exist_ok=True)
        (path / name).write_text(text, encoding="utf-8")
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "base"], check=True)
    subprocess.run([*git, "tag", "base"], check=True)

    def commit(changes, message="change"):
        for name, text in changes.items():
            if text is None:
                subprocess.run([*git, "rm", "-q", name], check=True)
            else:
                (path / name).write_text(text, encoding="utf-8")
        subprocess.run([*git, "add", "-A"], check=True)
        subprocess.run([*git, "commit", "-q", "-m", message], check=True)
    return git, commit


def test_ci_gates_every_changed_rule_and_a_regression_fails(demo_dir, tmp_path, capsys, monkeypatch):
    out, cfg = demo_dir
    rules = out / "rules"
    repo = tmp_path / "détections repo"  # non-ASCII on purpose: Git output is UTF-8 on Windows too
    repo.mkdir()
    base = (rules / "baseline.yml").read_text()
    git, commit = _git_repo(repo, {"rules/lsass.yml": base, "rules/other.yml": base, "README.md": "x"})
    args = ["ci", "--base-ref", "base", "--repo", str(repo), "--rules-dir", str(repo / "rules")]
    assert run(cfg, *args) == 0
    assert "nothing to gate" in capsys.readouterr().out
    commit({"README.md": "y"})
    assert run(cfg, *args) == 0  # a change outside the rules folder gates nothing
    commit({"rules/lsass.yml": (rules / "tighten-backup-agent.yml").read_text()})
    assert run(cfg, *args, "--report-dir", str(tmp_path / "r"), "--format", "md") == 0
    assert (tmp_path / "r" / "compare-lsass.md").exists()
    commit({"rules/other.yml": (rules / "drop-full-access-mask.yml").read_text()}, "drop a mask")
    capsys.readouterr()
    assert run(cfg, *args) == 1  # the regression fails the pull request
    assert "FAIL" in capsys.readouterr().out
    subprocess.run([*git, "mv", "rules/lsass.yml", "rules/renamed.yml"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "rename"], check=True)
    capsys.readouterr()
    assert run(cfg, *args, "--json") == 1
    printed = capsys.readouterr().out
    assert "rules/lsass.yml" in printed and "rules/renamed.yml" in printed  # compared with its old name
    commit({"rules/other.yml": None}, "delete")
    capsys.readouterr()
    assert run(cfg, *args) == 1
    assert "other.yml: deleted" in capsys.readouterr().out


def test_ci_refuses_bad_revisions_and_folders(demo_dir, tmp_path, capsys):
    out, cfg = demo_dir
    repo = tmp_path / "repo"
    repo.mkdir()
    _git_repo(repo, {"rules/a.yml": (out / "rules" / "baseline.yml").read_text()})
    base = ["ci", "--repo", str(repo), "--rules-dir", str(repo / "rules")]
    assert run(cfg, *base, "--base-ref=--output=/tmp/x") == 2
    assert "invalid Git revision" in capsys.readouterr().err
    assert run(cfg, *base, "--base-ref", "no-such-ref") == 2
    assert "git diff against" in capsys.readouterr().err
    assert run(cfg, "ci", "--base-ref", "base", "--repo", str(tmp_path / "none"), "--rules-dir", str(tmp_path)) == 2
    assert "not a Git work tree" in capsys.readouterr().err


def test_compare_refuses_an_option_as_revision(demo_dir, capsys):
    out, cfg = demo_dir
    assert run(cfg, "compare", "--candidate", str(out / "rules" / "baseline.yml"), "--baseline-ref=-p") == 2
    assert "invalid Git revision" in capsys.readouterr().err


def test_ci_removing_a_gated_rule_by_rename_or_move_fails(demo_dir, tmp_path, capsys):
    # v0.3.1: renaming rules/lsass.yml to lsass.yml.disabled gated nothing (exit 0).
    out, cfg = demo_dir
    repo = tmp_path / "repo"
    repo.mkdir()
    base = (out / "rules" / "baseline.yml").read_text()
    git, _commit = _git_repo(repo, {"rules/a.yml": base, "rules/b.yml": base, "attic/keep.txt": "x"})
    args = ["ci", "--base-ref", "base", "--repo", str(repo), "--rules-dir", str(repo / "rules")]
    subprocess.run([*git, "mv", "rules/a.yml", "rules/a.yml.disabled"], check=True)
    subprocess.run([*git, "mv", "rules/b.yml", "attic/b.yml"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "disable two rules"], check=True)
    capsys.readouterr()
    assert run(cfg, *args) == 1
    printed = capsys.readouterr().out
    assert "a.yml: deleted" in printed and "b.yml: deleted" in printed


def test_ci_rule_moved_into_the_folder_keeps_its_baseline(demo_dir, tmp_path, capsys):
    out, cfg = demo_dir
    repo = tmp_path / "repo"
    repo.mkdir()
    git, _commit = _git_repo(repo, {"attic/lsass.yml": (out / "rules" / "baseline.yml").read_text(),
                                   "rules/README.md": "gated rules"})
    (repo / "attic" / "lsass.yml").write_text((out / "rules" / "drop-full-access-mask.yml").read_text())
    subprocess.run([*git, "mv", "attic/lsass.yml", "rules/lsass.yml"], check=True)
    subprocess.run([*git, "commit", "-q", "-am", "move and weaken"], check=True)
    capsys.readouterr()
    assert run(cfg, "ci", "--base-ref", "base", "--repo", str(repo), "--rules-dir", str(repo / "rules")) == 1
    assert "attic/lsass.yml" in capsys.readouterr().out  # compared with the version it had before the move


def test_ci_writes_a_summary_with_deletions(demo_dir, tmp_path, capsys, monkeypatch):
    out, cfg = demo_dir
    repo = tmp_path / "repo"
    repo.mkdir()
    base = (out / "rules" / "baseline.yml").read_text()
    _git, commit = _git_repo(repo, {"rules/gone.yml": base, "rules/kept.yml": base})
    commit({"rules/gone.yml": None, "rules/kept.yml": (out / "rules" / "tighten-backup-agent.yml").read_text()})
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    reports = tmp_path / "reports"
    assert run(cfg, "ci", "--base-ref", "base", "--repo", str(repo), "--rules-dir", str(repo / "rules"),
               "--report-dir", str(reports), "--format", "md,json", "--github-summary") == 1
    data = json.loads((reports / "ci-summary.json").read_text(encoding="utf-8"))
    assert data["verdict"] == "FAIL" and data["exit_code"] == 1
    by_rule = {r["rule"]: r for r in data["rules"]}
    assert by_rule["rules/gone.yml"]["change"] == "deleted" and by_rule["rules/gone.yml"]["verdict"] == "FAIL"
    assert by_rule["rules/kept.yml"]["verdict"] == "PASS" and by_rule["rules/kept.yml"]["report"] == "compare-kept"
    assert (reports / "compare-kept.md").exists() and (reports / "ci-summary.md").exists()
    text = summary.read_text(encoding="utf-8")
    assert "`rules/gone.yml` | deleted | **FAIL**" in text and "PASS (exit code 0" not in text


@pytest.mark.parametrize(("policy", "code"), [("strict", 3), ("fail", 1), ("warn", 0)])
def test_ci_summary_keeps_the_verdict_whatever_the_policy(demo_dir, tmp_path, policy, code):
    # v0.3.1 patch 0007 wrote the verdict of the exit code: INCONCLUSIVE read PASS under warn, FAIL under fail.
    out, cfg = demo_dir
    repo = tmp_path / "repo"
    repo.mkdir()
    _git, commit = _git_repo(repo, {"rules/lsass.yml": (out / "rules" / "baseline.yml").read_text()})
    commit({"rules/lsass.yml": (out / "rules" / "broaden-new-benign-alerts.yml").read_text()})
    reports = tmp_path / "reports"
    assert run(cfg, "ci", "--base-ref", "base", "--repo", str(repo), "--rules-dir", str(repo / "rules"),
               "--report-dir", str(reports), "--format", "json", "--inconclusive-policy", policy) == code
    data = json.loads((reports / "ci-summary.json").read_text(encoding="utf-8"))
    assert (data["verdict"], data["exit_code"]) == ("INCONCLUSIVE", code)
    assert [(r["verdict"], r["exit_code"]) for r in data["rules"]] == [("INCONCLUSIVE", code)]
    heading = (reports / "ci-summary.md").read_text(encoding="utf-8").splitlines()[0]
    assert heading == f"## RuleGate pull-request gate: INCONCLUSIVE (exit code {code}, policy {policy})"


def test_ci_summary_names_the_policy_set_in_the_configuration(demo_dir, tmp_path):
    out, cfg = demo_dir
    data = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    data["gate"] = {**(data.get("gate") or {}), "inconclusive_policy": "warn"}
    warn_cfg = tmp_path / "warn.yaml"
    warn_cfg.write_text(yaml.safe_dump(data), encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    _git, commit = _git_repo(repo, {"rules/lsass.yml": (out / "rules" / "baseline.yml").read_text()})
    commit({"rules/lsass.yml": (out / "rules" / "broaden-new-benign-alerts.yml").read_text()})
    reports = tmp_path / "reports"
    assert run(warn_cfg, "ci", "--base-ref", "base", "--repo", str(repo), "--rules-dir", str(repo / "rules"),
               "--report-dir", str(reports), "--format", "json") == 0
    summary = json.loads((reports / "ci-summary.json").read_text(encoding="utf-8"))
    assert (summary["verdict"], summary["inconclusive_policy"]) == ("INCONCLUSIVE", "warn")


def _repo_with_gate_config(out, cfg, tmp_path):
    """A detection repository that keeps its RuleGate configuration and attack manifest under Git."""
    repo = tmp_path / "repo"
    repo.mkdir()
    data = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    manifest = repo / "datasets" / "attack.yaml"
    data["manifests"] = [str(manifest)]
    files = {"rules/lsass.yml": (out / "rules" / "baseline.yml").read_text(),
             "datasets/attack.yaml": Path(cfg.parent / "attack-manifest.yaml").read_text(encoding="utf-8"),
             "rulegate.yaml": yaml.safe_dump(data)}
    _git, commit = _git_repo(repo, files)
    return repo, data, commit


def test_ci_fails_when_a_change_relaxes_its_own_gate(demo_dir, tmp_path, capsys):
    # v0.4: the same pull request lost a detection and raised regression.max_lost, and passed.
    out, cfg = demo_dir
    repo, data, commit = _repo_with_gate_config(out, cfg, tmp_path)
    args = ["ci", "--base-ref", "base", "--repo", str(repo), "--rules-dir", str(repo / "rules"),
            "--report-dir", str(tmp_path / "r"), "--format", "json"]
    relaxed = {**data, "gate": {**(data.get("gate") or {}), "regression": {"max_lost": 5}}}
    commit({"rules/lsass.yml": (out / "rules" / "drop-full-access-mask.yml").read_text(),
            "rulegate.yaml": yaml.safe_dump(relaxed)})
    capsys.readouterr()
    assert run(repo / "rulegate.yaml", *args) == 1
    assert "gate inputs changed" in capsys.readouterr().out
    summary = json.loads((tmp_path / "r" / "ci-summary.json").read_text(encoding="utf-8"))
    assert summary["verdict"] == "FAIL"
    row = next(r for r in summary["rules"] if r["change"] == "gate inputs")
    assert (row["verdict"], row["exit_code"], row["rule"]) == ("FAIL", 1, "rulegate.yaml")


def test_ci_fails_when_a_change_edits_an_attack_manifest_and_a_rule(demo_dir, tmp_path, capsys):
    out, cfg = demo_dir
    repo, _data, commit = _repo_with_gate_config(out, cfg, tmp_path)
    manifest = yaml.safe_load((repo / "datasets" / "attack.yaml").read_text(encoding="utf-8"))
    manifest["scenarios"] = [s for s in manifest["scenarios"] if "procdump" not in s["id"]]  # hide the loss
    commit({"rules/lsass.yml": (out / "rules" / "drop-full-access-mask.yml").read_text(),
            "datasets/attack.yaml": yaml.safe_dump(manifest)})
    capsys.readouterr()
    assert run(repo / "rulegate.yaml", "ci", "--base-ref", "base", "--repo", str(repo),
               "--rules-dir", str(repo / "rules")) == 1
    assert "datasets/attack.yaml" in capsys.readouterr().out


def test_ci_gate_input_change_alone_gates_nothing_but_says_so(demo_dir, tmp_path, capsys):
    out, cfg = demo_dir
    repo, data, commit = _repo_with_gate_config(out, cfg, tmp_path)
    commit({"rulegate.yaml": yaml.safe_dump({**data, "gate": {"inconclusive_policy": "warn"}})})
    capsys.readouterr()
    assert run(repo / "rulegate.yaml", "ci", "--base-ref", "base", "--repo", str(repo),
               "--rules-dir", str(repo / "rules")) == 0
    printed = capsys.readouterr().out
    assert "nothing to gate" in printed and "rulegate.yaml" in printed and "review" in printed


# --- 0.5 ----------------------------------------------------------------------------------

def test_validate_accepts_folders(demo_dir, tmp_path, capsys):
    """0.4 read a folder as a file and answered "file not found" (exit 2)."""
    out, cfg = demo_dir
    assert run(cfg, "validate", str(out / "gating")) == 0
    assert "OK     " in capsys.readouterr().out
    assert run(cfg, "validate", str(out / "rules")) == 2  # holds the misspelt-field case
    text = capsys.readouterr().out
    assert text.count("OK     ") == len(demo.CASES) and "GrantedAcess" in text  # baseline + every case but one
    empty = tmp_path / "empty rules"
    empty.mkdir()
    assert run(cfg, "validate", str(empty)) == 2
    assert "no rule file" in capsys.readouterr().err


def test_ci_plan_reads_no_rule_and_no_dataset(demo_dir, tmp_path, capsys):
    out, cfg = demo_dir
    repo = tmp_path / "plan repo"
    repo.mkdir()
    base = (out / "rules" / "baseline.yml").read_text()
    _git, commit = _git_repo(repo, {"rules/lsass.yml": base, "rules/old.yml": base, "README.md": "x"})
    args = ["ci", "--base-ref", "base", "--repo", str(repo), "--rules-dir", str(repo / "rules"), "--plan"]
    assert run(cfg, *args) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["schema"] == "rulegate.ci-plan/1" and plan["rules"] == [] and not plan["needs_data"]
    commit({"rules/old.yml": None})
    assert run(cfg, *args) == 0
    plan = json.loads(capsys.readouterr().out)
    assert [r["change"] for r in plan["rules"]] == ["deleted"] and not plan["needs_data"]  # a deletion is judged alone
    commit({"rules/lsass.yml": "not even YAML: ["})  # never parsed by --plan
    assert run(cfg, *args) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["needs_data"] and {r["rule"] for r in plan["rules"]} == {"rules/lsass.yml", "rules/old.yml"}


def test_ci_with_nothing_to_gate_still_writes_a_summary(demo_dir, tmp_path, capsys, monkeypatch):
    out, cfg = demo_dir
    repo = tmp_path / "quiet repo"
    repo.mkdir()
    base = (out / "rules" / "baseline.yml").read_text()
    _git, commit = _git_repo(repo, {"rules/lsass.yml": base, "README.md": "x"})
    commit({"README.md": "docs only"})
    summary = tmp_path / "step summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    reports = tmp_path / "reports"
    assert run(cfg, "ci", "--base-ref", "base", "--repo", str(repo), "--rules-dir", str(repo / "rules"),
               "--report-dir", str(reports), "--github-summary") == 0
    data = json.loads((reports / "ci-summary.json").read_text(encoding="utf-8"))
    assert data["nothing_to_gate"] and data["exit_code"] == 0 and data["rules"] == []
    assert "nothing to gate" in summary.read_text(encoding="utf-8")


def test_fetch_and_prepare_skip_assets_already_prepared(demo_dir, tmp_path, capsys):
    """A cache restored in CI holds prepared files without their archives: nothing is downloaded again."""
    _out, cfg_path = demo_dir
    cfg = yaml.safe_load(cfg_path.read_text())
    cfg["benign"]["public_manifests"] = [str(_public_mirror(tmp_path))]
    cfg["benign"]["public_cache_dir"] = str(tmp_path / "public cache")
    cfg_path.write_text(yaml.safe_dump(cfg))
    assert run(cfg_path, "datasets", "fetch", "--split", "test") == 0
    assert run(cfg_path, "datasets", "prepare", "--split", "test", "--delete-archives") == 0
    capsys.readouterr()
    assert run(cfg_path, "datasets", "fetch", "--split", "test") == 0
    assert "prepared   a (prepared file matches its pin" in capsys.readouterr().out
    assert not (tmp_path / "public cache" / "archives" / "a.tgz").exists()
    assert run(cfg_path, "datasets", "prepare", "--split", "test") == 0
    assert "up to date a: 1 eligible" in capsys.readouterr().out
    prepared = next((tmp_path / "public cache" / "prepared").glob("*.jsonl.gz"))
    prepared.write_bytes(b"tampered")
    assert run(cfg_path, "datasets", "fetch", "--split", "test") == 0  # a modified file is fetched again
    assert "a (sha256 ok)" in capsys.readouterr().out
