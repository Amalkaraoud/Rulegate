"""Protect the default branch with a GitHub repository ruleset: dry run unless --apply.

The ruleset (docs/BRANCH_PROTECTION.md) forbids deleting the branch and force pushes, requires
signed commits, requires a pull request merged with a merge commit (so the signed commits reach
the branch unchanged), and requires the GitHub Actions checks to pass on an up-to-date branch.
Nobody bypasses it, administrators included.

    python tools/branch_protection.py                       # dry run: read state, print the plan
    python tools/branch_protection.py --offline --check "CI / x"   # print the payload, no network
    python tools/branch_protection.py --apply --confirm OWNER/REPO   # write it (needs admin)

It calls the GitHub CLI (`gh api`), so `gh auth login` must have been run. Without --apply it
only reads (GET requests). With --apply it writes one ruleset, then reads it back and compares.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections.abc import Callable, Sequence
from typing import Any

RULESET_NAME = "rulegate-protect-default-branch"
GITHUB_ACTIONS_APP_ID = 15368  # the app id GitHub gives every check run created by Actions

Runner = Callable[[Sequence[str], str | None], str]


class ProtectionError(Exception):
    """A step that must stop the procedure (missing input, refused write, mismatch)."""


def gh(args: Sequence[str], body: str | None = None) -> str:
    """Run `gh api ...`; `body` is sent on standard input as JSON."""
    cmd = ["gh", "api", "-H", "Accept: application/vnd.github+json", *args]
    if body is not None:
        cmd += ["--input", "-"]
    done = subprocess.run(cmd, input=body, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise ProtectionError(f"gh api {' '.join(args)} failed: {done.stderr.strip() or done.stdout.strip()}")
    return done.stdout


def build_ruleset(checks: Sequence[str]) -> dict[str, Any]:
    """The ruleset payload. Refuses an empty check list: protection without checks proves nothing."""
    names = sorted(set(checks))
    if not names:
        raise ProtectionError("no required check: give --check NAME or let the script read them from the "
                              "default branch")
    return {
        "name": RULESET_NAME,
        "target": "branch",
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
        "rules": [
            {"type": "deletion"},
            {"type": "non_fast_forward"},
            {"type": "required_signatures"},
            {"type": "pull_request", "parameters": {
                "required_approving_review_count": 0,
                "dismiss_stale_reviews_on_push": True,
                "require_code_owner_review": False,
                "require_last_push_approval": False,
                "required_review_thread_resolution": True,
                "allowed_merge_methods": ["merge"],
            }},
            {"type": "required_status_checks", "parameters": {
                "strict_required_status_checks_policy": True,
                "do_not_enforce_on_create": False,
                "required_status_checks": [{"context": n, "integration_id": GITHUB_ACTIONS_APP_ID}
                                           for n in names],
            }},
        ],
    }


def head_checks(repo: str, run: Runner) -> list[str]:
    """Names of the successful GitHub Actions check runs on the default branch head."""
    info = json.loads(run([f"repos/{repo}"], None))
    branch = info["default_branch"]
    data = json.loads(run([f"repos/{repo}/commits/{branch}/check-runs?per_page=100"], None))
    return sorted({c["name"] for c in data.get("check_runs", [])
                   if (c.get("app") or {}).get("id") == GITHUB_ACTIONS_APP_ID and c.get("conclusion") == "success"})


def find_ruleset(repo: str, run: Runner) -> dict[str, Any] | None:
    for item in json.loads(run([f"repos/{repo}/rulesets?per_page=100"], None)):
        if item.get("name") == RULESET_NAME:
            found: dict[str, Any] = json.loads(run([f"repos/{repo}/rulesets/{item['id']}"], None))
            return found
    return None


def _comparable(ruleset: dict[str, Any]) -> dict[str, Any]:
    """The parts of a ruleset this script sets, in a canonical form for comparison."""
    rules = {}
    for r in ruleset.get("rules", []):
        params = dict(r.get("parameters") or {})
        if r["type"] == "required_status_checks":
            params["required_status_checks"] = sorted(
                (c["context"], c.get("integration_id")) for c in params.get("required_status_checks", []))
        rules[r["type"]] = params
    return {"enforcement": ruleset.get("enforcement"), "target": ruleset.get("target"),
            "include": sorted(((ruleset.get("conditions") or {}).get("ref_name") or {}).get("include", [])),
            "bypass": ruleset.get("bypass_actors") or [], "rules": rules}


def differences(current: dict[str, Any] | None, wanted: dict[str, Any]) -> list[str]:
    """Readable differences between the live ruleset and the wanted one (empty: up to date)."""
    if current is None:
        return [f"ruleset {RULESET_NAME!r} does not exist: it would be created"]
    have, want = _comparable(current), _comparable(wanted)
    out = [f"{key}: {have[key]!r} -> {want[key]!r}" for key in ("enforcement", "target", "include", "bypass")
           if have[key] != want[key]]
    for rule in sorted(set(have["rules"]) | set(want["rules"])):
        a, b = have["rules"].get(rule), want["rules"].get(rule)
        if a is None:
            out.append(f"rule {rule}: missing, would be added")
        elif b is None:
            out.append(f"rule {rule}: present, would be removed")
        else:
            # Only the parameters this script sets: GitHub may return others with default values.
            out += [f"rule {rule}.{k}: {a.get(k)!r} -> {b[k]!r}" for k in sorted(b) if a.get(k) != b[k]]
    return out


def main(argv: Sequence[str] | None = None, run: Runner = gh) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", default="Amalkaraoud/Rulegate", help="OWNER/REPO")
    parser.add_argument("--check", action="append", default=[],
                        help="required check name (repeatable); default: the successful GitHub Actions "
                             "checks of the default branch head")
    parser.add_argument("--offline", action="store_true", help="print the payload only, no network call")
    parser.add_argument("--apply", action="store_true", help="write the ruleset (default: dry run)")
    parser.add_argument("--confirm", default="", help="with --apply: repeat OWNER/REPO to confirm the write")
    args = parser.parse_args(argv)
    try:
        if args.offline:
            if args.apply:
                raise ProtectionError("--offline cannot be combined with --apply")
            print(json.dumps(build_ruleset(args.check), indent=2))
            return 0
        checks = args.check or head_checks(args.repo, run)
        wanted = build_ruleset(checks)
        print(f"Repository: {args.repo}\nRequired checks ({len(checks)}):")
        for name in sorted(set(checks)):
            print(f"  - {name}")
        current = find_ruleset(args.repo, run)
        diff = differences(current, wanted)
        print("Changes:" if diff else "The ruleset is already up to date.")
        for line in diff:
            print(f"  {line}")
        if not args.apply:
            print("\nDry run: nothing was changed. Payload:\n" + json.dumps(wanted, indent=2))
            return 0
        if not diff:
            return 0
        if args.confirm != args.repo:
            raise ProtectionError(f"--apply writes to {args.repo}: add --confirm {args.repo} to proceed")
        body = json.dumps(wanted)
        if current is None:
            run(["--method", "POST", f"repos/{args.repo}/rulesets"], body)
        else:
            run(["--method", "PUT", f"repos/{args.repo}/rulesets/{current['id']}"], body)
        after = differences(find_ruleset(args.repo, run), wanted)
        if after:
            raise ProtectionError("the ruleset read back differs from the one sent: " + "; ".join(after))
        print("Applied and read back: the live ruleset matches.")
        return 0
    except (ProtectionError, json.JSONDecodeError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
