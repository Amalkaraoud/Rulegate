"""tools/branch_protection.py: dry run by default, one confirmed write, read back and compared."""

import importlib.util
import json

import pytest
from conftest import ROOT

_spec = importlib.util.spec_from_file_location("branch_protection", ROOT / "tools" / "branch_protection.py")
bp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bp)

REPO = "Fictive/Repo"
CHECKS = ["Tests (ubuntu-24.04, Python 3.13)", "Secret scan"]


class FakeGitHub:
    """Answers the GET requests the script makes; records every call."""

    def __init__(self, rulesets=(), check_runs=None, store_writes=True, alter=False):
        self.calls = []
        self.rulesets = {i + 1: r for i, r in enumerate(rulesets)}
        self.check_runs = check_runs if check_runs is not None else [
            {"name": n, "app": {"id": 15368}, "conclusion": "success"} for n in CHECKS]
        self.store_writes = store_writes
        self.alter = alter

    def __call__(self, args, body=None):
        self.calls.append((list(args), body))
        if args[0] == "--method":
            method, path = args[1], args[2]
            if self.store_writes:
                stored = json.loads(body)
                if self.alter:
                    stored["enforcement"] = "disabled"
                rid = int(path.rsplit("/", 1)[1]) if method == "PUT" else len(self.rulesets) + 1
                self.rulesets[rid] = stored
            return "{}"
        path = args[0]
        if path == f"repos/{REPO}":
            return json.dumps({"default_branch": "main"})
        if path.startswith(f"repos/{REPO}/commits/main/check-runs"):
            return json.dumps({"check_runs": self.check_runs})
        if path.startswith(f"repos/{REPO}/rulesets?"):
            return json.dumps([{"id": i, "name": r["name"]} for i, r in self.rulesets.items()])
        if path.startswith(f"repos/{REPO}/rulesets/"):
            rid = int(path.rsplit("/", 1)[1])
            return json.dumps({**self.rulesets[rid], "id": rid})
        raise AssertionError(f"unexpected call {args}")

    @property
    def writes(self):
        return [c for c in self.calls if c[0][0] == "--method"]


def test_payload_is_strict():
    r = bp.build_ruleset(CHECKS + CHECKS)
    rules = {x["type"]: x.get("parameters") for x in r["rules"]}
    assert r["enforcement"] == "active" and r["bypass_actors"] == []
    assert r["conditions"]["ref_name"]["include"] == ["~DEFAULT_BRANCH"]
    assert {"deletion", "non_fast_forward", "required_signatures"} <= set(rules)
    assert rules["pull_request"]["allowed_merge_methods"] == ["merge"]  # signed commits kept as they are
    checks = rules["required_status_checks"]
    assert checks["strict_required_status_checks_policy"] is True
    assert [c["context"] for c in checks["required_status_checks"]] == sorted(set(CHECKS))
    assert {c["integration_id"] for c in checks["required_status_checks"]} == {15368}
    with pytest.raises(bp.ProtectionError, match="no required check"):
        bp.build_ruleset([])


def test_dry_run_only_reads(capsys):
    fake = FakeGitHub()
    assert bp.main(["--repo", REPO], run=fake) == 0
    assert fake.writes == []
    out = capsys.readouterr().out
    assert "Dry run: nothing was changed" in out and "would be created" in out and "Secret scan" in out


def test_checks_from_head_keep_only_successful_actions_runs():
    fake = FakeGitHub(check_runs=[{"name": "a", "app": {"id": 15368}, "conclusion": "success"},
                                  {"name": "b", "app": {"id": 1}, "conclusion": "success"},
                                  {"name": "c", "app": {"id": 15368}, "conclusion": "failure"}])
    assert bp.head_checks(REPO, fake) == ["a"]


def test_apply_needs_confirmation_then_writes_once_and_verifies(capsys):
    fake = FakeGitHub()
    assert bp.main(["--repo", REPO, "--apply"], run=fake) == 2
    assert fake.writes == [] and "--confirm Fictive/Repo" in capsys.readouterr().err
    assert bp.main(["--repo", REPO, "--apply", "--confirm", REPO], run=fake) == 0
    assert len(fake.writes) == 1 and fake.writes[0][0][:2] == ["--method", "POST"]
    assert "read back" in capsys.readouterr().out
    # Re-running is a no-op: nothing to change, no write.
    assert bp.main(["--repo", REPO, "--apply", "--confirm", REPO], run=fake) == 0
    assert len(fake.writes) == 1


def test_apply_updates_an_existing_ruleset_in_place():
    old = bp.build_ruleset(["Secret scan"])
    fake = FakeGitHub(rulesets=[old])
    assert bp.main(["--repo", REPO, "--apply", "--confirm", REPO], run=fake) == 0
    assert fake.writes[0][0][:3] == ["--method", "PUT", f"repos/{REPO}/rulesets/1"]


def test_a_write_that_does_not_stick_is_an_error(capsys):
    fake = FakeGitHub(alter=True)
    assert bp.main(["--repo", REPO, "--apply", "--confirm", REPO], run=fake) == 2
    assert "differs" in capsys.readouterr().err


def test_differences_name_each_change():
    current = bp.build_ruleset(["a"])
    current["bypass_actors"] = [{"actor_id": 5, "actor_type": "RepositoryRole"}]
    current["rules"] = [r for r in current["rules"] if r["type"] != "required_signatures"]
    current["rules"].append({"type": "creation"})
    diff = bp.differences(current, bp.build_ruleset(["a", "b"]))
    text = "\n".join(diff)
    assert "bypass" in text and "required_signatures: missing" in text and "creation: present" in text
    assert "required_status_checks" in text
    assert bp.differences(bp.build_ruleset(["a"]), bp.build_ruleset(["a"])) == []
    echoed = bp.build_ruleset(["a"])  # GitHub may read back parameters it set to defaults
    next(r for r in echoed["rules"] if r["type"] == "pull_request")["parameters"]["required_reviewers"] = []
    assert bp.differences(echoed, bp.build_ruleset(["a"])) == []


def test_offline_prints_the_payload_without_network(capsys):
    def no_network(args, body=None):
        raise AssertionError("network call in offline mode")
    assert bp.main(["--offline", "--check", "x"], run=no_network) == 0
    assert json.loads(capsys.readouterr().out)["name"] == bp.RULESET_NAME
    assert bp.main(["--offline", "--apply", "--check", "x"], run=no_network) == 2


def test_gh_errors_stop_the_procedure(monkeypatch, capsys):
    class Done:
        returncode, stdout, stderr = 1, "", "HTTP 403: Resource not accessible"
    monkeypatch.setattr(bp.subprocess, "run", lambda *a, **k: Done())
    assert bp.main(["--repo", REPO]) == 2
    assert "403" in capsys.readouterr().err
