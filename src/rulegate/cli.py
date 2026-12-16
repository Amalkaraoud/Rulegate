"""RuleGate command line.

Verdict commands (``evaluate``, ``compare``) exit with 0 PASS, 1 FAIL, 2 ERROR,
3 INCONCLUSIVE (``--inconclusive-policy`` maps INCONCLUSIVE to 1 with ``fail`` or 0 with
``warn``). Every other command exits 0 on success and 2 on error. Any unexpected
exception is reported and exits 2: an error never becomes a PASS.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import __version__
from .verdict import EXIT_ERROR

KEY_ENV = "RULEGATE_PSEUDO_KEY"
DEFAULT_CONFIG = "rulegate.yaml"


class UsageError(Exception):
    """A user error (bad argument, missing file): exit 2 with a one-line message."""


# --- helpers ---------------------------------------------------------------------------

def _load_cfg(path: str) -> dict[str, Any]:
    from .evaluate import config_problems, load_config
    p = Path(path)
    if not p.is_file():
        raise UsageError(f"configuration file {p} not found (pass --config)")
    cfg = load_config(p)
    if not isinstance(cfg, dict):
        raise UsageError(f"{p} is not a YAML mapping")
    problems = config_problems(cfg)
    if problems:
        raise UsageError(f"{p}: {'; '.join(problems)} (a misspelt setting would be ignored)")
    return cfg


def _gating_rules(cfg: dict[str, Any]) -> list[Path]:
    folder = Path((cfg.get("rules") or {}).get("gating", "rules"))
    rules = sorted([*folder.glob("*.yml"), *folder.glob("*.yaml")])
    if not rules:
        raise UsageError(f"no rule found in {folder}; pass rule files explicitly")
    return rules


def _formats(value: str) -> list[str]:
    from .render import FORMATS
    out = [f.strip() for f in value.split(",") if f.strip()]
    bad = [f for f in out if f not in FORMATS]
    if bad:
        raise UsageError(f"unknown report format(s) {', '.join(bad)}; choose from {', '.join(FORMATS)}")
    return out


def _apply_policy(cfg: dict[str, Any], policy: str | None) -> None:
    if policy:
        cfg.setdefault("gate", {})
        cfg["gate"] = {**(cfg.get("gate") or {}), "inconclusive_policy": policy}


def _emit(result: dict[str, Any], args: argparse.Namespace, stem: str) -> None:
    from .render import render, write_all
    if args.report_dir:
        for path in write_all(result, args.report_dir, _formats(args.format), stem):
            print(f"wrote {path}", file=sys.stderr)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if args.github_summary and summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(render(result, "summary"))
    print(render(result, "json" if args.json else "md"))


# --- verdict commands -------------------------------------------------------------------

def cmd_evaluate(args: argparse.Namespace) -> int:
    from .gate import evaluate_rules
    cfg = _load_cfg(args.config)
    _apply_policy(cfg, args.inconclusive_policy)
    rules: list[str | Path] = [Path(r) for r in args.rules] if args.rules else list(_gating_rules(cfg))
    for r in map(Path, rules):
        if not r.is_file():
            raise UsageError(f"rule file {r} not found")
    result = evaluate_rules(cfg, rules, dev_only=args.dev)
    _emit(result, args, "evaluate-dev" if args.dev else "evaluate")
    return int(result["exit_code"])


def cmd_compare(args: argparse.Namespace) -> int:
    return int(_compare_one(args, "compare-dev" if args.dev else "compare")["exit_code"])


def _compare_one(args: argparse.Namespace, stem: str) -> dict[str, Any]:
    from .gate import compare_rules, load_rule_version, read_rule_at_ref, read_rule_file
    cfg = _load_cfg(args.config)
    _apply_policy(cfg, args.inconclusive_policy)
    extra = (cfg.get("fields") or {}).get("extra") or []
    cand_path = Path(args.candidate)
    if not cand_path.is_file():
        raise UsageError(f"candidate rule {cand_path} not found")
    if bool(args.baseline) == bool(args.baseline_ref):
        raise UsageError("give exactly one of --baseline FILE or --baseline-ref GIT_REF")
    if args.baseline:
        base_source = Path(args.baseline).as_posix()
        if not Path(args.baseline).is_file():
            raise UsageError(f"baseline rule {args.baseline} not found")
        base_text = read_rule_file(args.baseline)
    else:
        at = getattr(args, "baseline_path", None) or cand_path  # a renamed rule keeps its history
        base_source = f"{args.baseline_ref}:{Path(at).as_posix()}"
        base_text = read_rule_at_ref(args.baseline_ref, at, args.repo)
    baseline = load_rule_version("baseline", base_source, base_text, extra)
    candidate = load_rule_version("candidate", cand_path.as_posix(), read_rule_file(cand_path), extra)
    result = compare_rules(cfg, baseline, candidate, dev_only=args.dev)
    _emit(result, args, stem)
    return result


def _changed_rules(base_ref: str, folder: Path, repo: Path) -> list[tuple[str, Path, Path | None]]:
    """(status, path, old path) of gated rule files added, modified, renamed or deleted since ``base_ref``.

    The diff covers the whole repository, so a move or rename is seen from both ends: a rule moved
    out of the gated folder, or renamed to a name that is not a rule file (``x.yml.disabled``), is
    a deletion (status D, ``path`` is the old name). ``old path`` is set for a rename into or
    inside the folder (status R): the baseline is read from the old name.
    """
    if not base_ref or base_ref.startswith("-"):
        raise UsageError(f"invalid Git revision {base_ref!r}")
    # Git prints paths in UTF-8 on every platform, whatever the locale code page.
    top = subprocess.run(["git", "-C", str(repo), "rev-parse", "--show-toplevel"],
                         capture_output=True, text=True, encoding="utf-8", check=False)
    if top.returncode != 0:
        raise UsageError(f"{repo} is not a Git work tree")
    root = Path(top.stdout.strip())
    rel = folder.resolve().relative_to(root.resolve()).as_posix()
    diff = subprocess.run(["git", "-C", str(root), "diff", "--name-status", "--find-renames", "-z",
                           f"{base_ref}...HEAD"],
                          capture_output=True, text=True, encoding="utf-8", check=False)
    if diff.returncode != 0:
        raise UsageError(f"git diff against {base_ref!r} failed: {diff.stderr.strip()}")

    def gated(path: str) -> bool:
        inside = rel == "." or path == rel or path.startswith(rel.rstrip("/") + "/")
        return inside and path.endswith((".yml", ".yaml"))

    tokens = [t for t in diff.stdout.split("\0") if t]
    out: list[tuple[str, Path, Path | None]] = []
    i = 0
    while i < len(tokens):
        status = tokens[i][0]
        if status in "RC":
            old, new, i = tokens[i + 1], tokens[i + 2], i + 3
        else:
            old, new, i = "", tokens[i + 1], i + 2
        if status == "R" and gated(old) and not gated(new):
            out.append(("D", root / old, None))  # the gated rule left the folder or stopped being a rule
        elif status == "D":
            if gated(new):
                out.append(("D", root / new, None))
        elif gated(new):
            out.append((status, root / new, root / old if status == "R" else None))
    return sorted(out, key=lambda item: item[1].as_posix())


def _gate_inputs(cfg: dict[str, Any], config: str) -> list[Path]:
    """The files that decide how a rule is judged: the configuration and every manifest it names.

    Scenario and benign data files are pinned by SHA-256 in the manifests, so a change to them
    needs a manifest change too.
    """
    benign = cfg.get("benign") or {}
    names = [config, *(cfg.get("manifests") or []), *(benign.get("public_manifests") or []),
             *(benign.get("jsonl_manifests") or []), *(benign.get("manifests") or [])]
    return [Path(str(n)) for n in names]


def _changed_gate_inputs(base_ref: str, repo: Path, inputs: list[Path]) -> list[str]:
    """Gate inputs inside the repository that differ from ``base_ref`` (paths relative to its root).

    A pull request that changes a rule and, at the same time, the configuration or the evidence it
    is judged on can relax its own gate (raise a limit, drop the scenario it no longer detects).
    Inputs outside the repository are not under the pull request's control and are ignored.
    """
    top = subprocess.run(["git", "-C", str(repo), "rev-parse", "--show-toplevel"],
                         capture_output=True, text=True, encoding="utf-8", check=False)
    root = Path(top.stdout.strip()).resolve()
    diff = subprocess.run(["git", "-C", str(root), "diff", "--name-only", "--no-renames", "-z",
                           f"{base_ref}...HEAD"],
                          capture_output=True, text=True, encoding="utf-8", check=False)
    if top.returncode != 0 or diff.returncode != 0:
        raise UsageError(f"git diff against {base_ref!r} failed: {diff.stderr.strip()}")
    changed = {t for t in diff.stdout.split("\0") if t}
    wanted = {p.resolve().relative_to(root).as_posix() for p in inputs if p.resolve().is_relative_to(root)}
    return sorted(changed & wanted)


def _write_ci_summary(rows: list[dict[str, Any]], args: argparse.Namespace, worst_code: int,
                      policy: str, note: str = "") -> None:
    """One line per changed rule, in the report folder and the GitHub job summary.

    Verdicts are the gate's verdicts, never read back from exit codes: under the ``warn`` or
    ``fail`` policy an INCONCLUSIVE rule keeps its verdict and only its exit code changes.
    """
    from .verdict import worst
    if rows:
        verdict = worst(r["verdict"] for r in rows).value
        lines = [f"## RuleGate pull-request gate: {verdict} (exit code {worst_code}, policy {policy})", "",
                 "| Rule | Change | Verdict | Exit | Report |", "|---|---|---|---:|---|"]
        for r in rows:
            lines.append(f"| `{r['rule']}` | {r['change']} | **{r['verdict']}** | {r['exit_code']} | "
                         f"{r['report'] or r['reason']} |")
    else:
        # No gated rule changed: the gate does not apply, so the required check lets the change merge.
        verdict = "PASS"
        lines = [f"## RuleGate pull-request gate: nothing to gate (exit code {worst_code})", "",
                 f"No gated rule changed since `{args.base_ref}`."]
        if note:
            lines += ["", note]
    text = "\n".join(lines) + "\n"
    if args.report_dir:
        folder = Path(args.report_dir)
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "ci-summary.md").write_text(text, encoding="utf-8", newline="\n")
        data = {"schema": "rulegate.ci-summary/1", "base_ref": args.base_ref, "exit_code": worst_code,
                "verdict": verdict, "inconclusive_policy": policy, "rules": rows,
                "nothing_to_gate": not rows}
        (folder / "ci-summary.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8",
                                                newline="\n")
        print(f"wrote {folder / 'ci-summary.md'}", file=sys.stderr)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if args.github_summary and summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(text)


def _print_plan(args: argparse.Namespace, folder: Path, changed: list[tuple[str, Path, Path | None]],
                inputs: list[str]) -> int:
    """``ci --plan``: what a gate run would look at, without reading any rule or dataset.

    ``needs_data`` is true when at least one changed rule will be compared, so a workflow that is a
    required status check can skip the dataset download on pull requests that change no rule.
    """
    root = Path(args.repo).resolve()
    kinds = {"A": "added", "M": "modified", "R": "renamed", "C": "copied", "D": "deleted", "T": "type changed"}
    rules = [{"rule": (p.relative_to(root) if p.is_relative_to(root) else p).as_posix(),
              "change": kinds.get(status, status), "old_path": old.name if old else None}
             for status, p, old in changed]
    plan = {"schema": "rulegate.ci-plan/1", "base_ref": args.base_ref, "rules_dir": folder.as_posix(),
            "rules": rules, "gate_inputs": inputs, "needs_data": any(status != "D" for status, _, _ in changed)}
    print(json.dumps(plan, indent=2, sort_keys=True))
    return 0


def cmd_ci(args: argparse.Namespace) -> int:
    """Gate every rule changed since a base revision; exit with the worst code."""
    from .verdict import EXIT_FAIL
    cfg = _load_cfg(args.config)
    folder = Path(args.rules_dir or (cfg.get("rules") or {}).get("gating", "rules"))
    changed = _changed_rules(args.base_ref, folder, Path(args.repo))
    inputs = _changed_gate_inputs(args.base_ref, Path(args.repo), _gate_inputs(cfg, args.config))
    if args.plan:
        return _print_plan(args, folder, changed, inputs)
    from .gate import gate_settings
    policy = args.inconclusive_policy or str(gate_settings(cfg)["inconclusive_policy"])
    if not changed:
        print(f"no rule changed under {folder.as_posix()} since {args.base_ref}: nothing to gate")
        note = ""
        if inputs:
            note = f"gate inputs changed ({', '.join(inputs)}): they apply from the next change; review them by hand"
            print(note)
        _write_ci_summary([], args, 0, policy, note)
        return 0
    order = {0: 0, 3: 1, 1: 2, 2: 3}
    kinds = {"A": "added", "M": "modified", "R": "renamed", "C": "copied", "D": "deleted", "T": "type changed"}
    worst_code = 0
    rows: list[dict[str, Any]] = []
    if inputs:
        # Fail closed: the rules below would be judged by inputs the same change rewrote.
        reason = ("gate inputs changed in the same change as gated rules; merge the gate change "
                  "first, then the rules")
        print(f"FAIL   gate inputs changed ({', '.join(inputs)}): {reason}")
        for name in inputs:
            rows.append({"rule": name, "change": "gate inputs", "old_path": None, "report": None,
                         "reason": reason, "verdict": "FAIL", "exit_code": EXIT_FAIL})
        worst_code = EXIT_FAIL
    for status, path, old_path in changed:
        rel_path = path.relative_to(Path(args.repo).resolve()) if path.is_relative_to(
            Path(args.repo).resolve()) else path
        row: dict[str, Any] = {"rule": rel_path.as_posix(), "change": kinds.get(status, status),
                               "old_path": old_path.name if old_path else None, "report": None, "reason": ""}
        if status == "D":
            reason = "deleted; every scenario it detected is lost (review and gate by hand)"
            print(f"FAIL   {path.name}: {reason}")
            code, verdict = EXIT_FAIL, "FAIL"
            row["reason"] = reason
        else:
            stem = f"compare-{path.stem}"
            sub = argparse.Namespace(**{**vars(args), "candidate": str(path), "baseline": None,
                                        "baseline_ref": args.base_ref, "baseline_path": old_path,
                                        "dev": False})
            result = _compare_one(sub, stem)
            code, verdict = int(result["exit_code"]), str(result["verdict"])
            row["report"] = stem if args.report_dir else None
        row.update({"verdict": verdict, "exit_code": code})
        rows.append(row)
        if order[code] > order[worst_code]:
            worst_code = code
    _write_ci_summary(rows, args, worst_code, policy)
    return worst_code


def _expand_rule_paths(paths: list[str]) -> list[str]:
    """Rule files named directly, plus the ``*.yml`` and ``*.yaml`` files of each folder named
    (not recursive, like the gated folder). A folder without any rule file is a usage error; a
    missing path is kept, so that it is reported as not found."""
    out: list[str] = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            found = sorted([*p.glob("*.yml"), *p.glob("*.yaml")])
            if not found:
                raise UsageError(f"no rule file (*.yml, *.yaml) in folder {p}")
            out += [str(f) for f in found]
        else:
            out.append(raw)
    return out


def cmd_validate(args: argparse.Namespace) -> int:
    from .gate import load_rule_version, read_rule_file
    extra: list[str] = []
    if Path(args.config).is_file():
        extra = (_load_cfg(args.config).get("fields") or {}).get("extra") or []
    worst_code = 0
    for r in _expand_rule_paths(args.rules):
        text = read_rule_file(r)
        v = load_rule_version(Path(r).stem, Path(r).as_posix(), text, extra)
        if v.usable:
            mismatch = v.fields.case_mismatch if v.fields else []
            note = f" (field case differs from schema: {mismatch})" if mismatch else ""
            print(f"OK     {r}: {v.title} [{', '.join(v.fields.fields) if v.fields else ''}]{note}")
        else:
            worst_code = EXIT_ERROR
            print(f"ERROR  {r}: {v.error or 'file not found'}")
    return worst_code


def cmd_report(args: argparse.Namespace) -> int:
    from .render import render
    data = json.loads(Path(args.result).read_text(encoding="utf-8"))
    if data.get("schema") != "rulegate.report/1":
        raise UsageError(f"{args.result} is not a RuleGate v0.3 JSON report (schema {data.get('schema')!r})")
    text = render(data, args.format)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {args.out}", file=sys.stderr)
    else:
        print(text)
    return 0


# --- datasets -----------------------------------------------------------------------------

def _public_manifests(cfg: dict[str, Any]) -> list[Any]:
    from .corpora import load_public_manifest
    return [load_public_manifest(m) for m in (cfg.get("benign") or {}).get("public_manifests") or []]


def _public_cache(cfg: dict[str, Any]) -> str:
    benign = cfg.get("benign") or {}
    return str(benign.get("public_cache_dir") or Path(cfg.get("cache_dir", "data/cache")) / "public")


def _limits(cfg: dict[str, Any]) -> dict[str, Any]:
    ds = cfg.get("datasets") or {}
    return {"timeout": float(ds.get("timeout_s", 60)),
            "max_bytes": int(float(ds.get("max_download_mb", 200)) * 1024 * 1024)}


def cmd_datasets(args: argparse.Namespace) -> int:
    from .datasets import cached_path, fetch_scenario, sha256_file
    from .gate import all_scenarios
    cfg = _load_cfg(args.config)
    scenarios = all_scenarios(cfg)
    if args.split:
        scenarios = [s for s in scenarios if s.split == args.split]
    publics = [] if args.attack_only else _public_manifests(cfg)
    lim = _limits(cfg)
    if args.action == "list":
        print(f"{'scenario':48} {'split':8} {'cluster':24} source")
        for s in scenarios:
            print(f"{s.id:48} {s.split:8} {s.cluster:24} {s.meta.get('source', '')} ({s.meta.get('license', '')})")
        for m in publics:
            for a in m.assets:
                size = f"{a.size / 1e6:.0f} MB" if a.size else "size unknown"
                print(f"{a.id:48} {a.split:8} {a.host:24} {m.source} ({m.license}, {m.category}, {size})")
        return 0
    if args.action == "size":
        total = sum(a.size or 0 for m in publics for a in m.assets if not args.split or a.split == args.split)
        print(f"attack scenarios: {len(scenarios)} files (sizes are checked against the pin on download)")
        print(f"benign archives : {total / 1e6:,.0f} MB to download, prepared once into small files")
        free = shutil.disk_usage(Path(cfg.get("cache_dir", "data/cache")).resolve().anchor).free
        print(f"free disk space : {free / 1e9:,.1f} GB")
        return 0
    failures = 0
    if args.action == "fetch":
        for s in scenarios:
            try:
                _, status = fetch_scenario(s, cfg.get("cache_dir", "data/cache"), **lim)
                print(f"{status:10} {s.id} (sha256 ok)")
            except Exception as exc:  # noqa: BLE001 # reported as ERROR, never a PASS
                failures += 1
                print(f"ERROR      {s.id}: {exc}", file=sys.stderr)
        from .benign import Denominator
        from .corpora import fetch_asset, read_prepared
        denom = Denominator.from_config(cfg)
        for m in publics:
            for a in m.assets:
                if args.split and a.split != args.split:
                    continue
                try:
                    read_prepared(a, _public_cache(cfg), denom)  # checked against the pin and the filter
                    print(f"{'prepared':10} {a.id} (prepared file matches its pin; archive not needed)")
                    continue
                except Exception:  # noqa: BLE001,S110 # not prepared or stale: download the archive
                    pass
                try:
                    _path, status = fetch_asset(a, _public_cache(cfg), timeout=lim["timeout"],
                                               max_bytes=max(lim["max_bytes"], a.size or 0))
                    print(f"{status:10} {a.id} (sha256 ok)")
                except Exception as exc:  # noqa: BLE001 # reported as ERROR, never a PASS
                    failures += 1
                    print(f"ERROR      {a.id}: {exc}", file=sys.stderr)
    elif args.action == "verify":
        for s in scenarios:
            try:
                cached_path(s, cfg.get("cache_dir", "data/cache"))
                print(f"ok         {s.id}")
            except Exception as exc:  # noqa: BLE001 # reported as ERROR, never a PASS
                failures += 1
                print(f"ERROR      {s.id}: {exc}", file=sys.stderr)
        from .benign import Denominator
        from .corpora import read_prepared
        denom = Denominator.from_config(cfg)
        for m in publics:
            for a in m.assets:
                if args.split and a.split != args.split:
                    continue
                archive = Path(_public_cache(cfg)) / "archives" / a.file
                try:
                    meta, _ = read_prepared(a, _public_cache(cfg), denom)
                    print(f"ok         {a.id} (prepared, {meta['eligible']} eligible events)")
                except Exception as exc:  # noqa: BLE001 # reported as ERROR, never a PASS
                    if archive.exists() and sha256_file(archive) == a.sha256:
                        print(f"pending    {a.id}: archive ok, run `rulegate datasets prepare`")
                    else:
                        failures += 1
                        print(f"ERROR      {a.id}: {exc}", file=sys.stderr)
    elif args.action == "prepare":
        from .benign import Denominator
        from .corpora import DEFAULT_MAX_EXTRACT_BYTES, prepare_asset, read_prepared
        denom = Denominator.from_config(cfg)
        max_extract = int(float((cfg.get("datasets") or {}).get("max_extract_mb", DEFAULT_MAX_EXTRACT_BYTES / 2**20))
                          * 2**20)
        for m in publics:
            for a in m.assets:
                if args.split and a.split != args.split:
                    continue
                if not (Path(_public_cache(cfg)) / "archives" / a.file).exists():
                    try:  # restored from a cache, archive deleted: nothing to redo if it matches the pin
                        meta, _ = read_prepared(a, _public_cache(cfg), denom)
                        print(f"up to date {a.id}: {meta['eligible']} eligible (prepared file matches its pin)")
                        continue
                    except Exception:  # noqa: BLE001,S110 # fall through: prepare_asset reports the problem
                        pass
                try:
                    meta = prepare_asset(a, _public_cache(cfg), denom, max_extract_bytes=max_extract)
                    note = " (reader stopped early: see report)" if meta["read"]["truncated"] else ""
                    print(f"prepared   {a.id}: {meta['read']['records']:,} records, "
                          f"{meta['eligible']} eligible{note}")
                    if args.delete_archives:
                        (Path(_public_cache(cfg)) / "archives" / a.file).unlink(missing_ok=True)
                except Exception as exc:  # noqa: BLE001 # reported as ERROR, never a PASS
                    failures += 1
                    print(f"ERROR      {a.id}: {exc}", file=sys.stderr)
    return EXIT_ERROR if failures else 0


def cmd_fetch(args: argparse.Namespace) -> int:
    """v0.2 alias: download the attack scenarios only."""
    args.action, args.split, args.attack_only = "fetch", None, True
    return cmd_datasets(args)


# --- doctor -----------------------------------------------------------------------------

def cmd_doctor(args: argparse.Namespace) -> int:
    problems = 0

    def line(status: str, what: str, detail: str = "") -> None:
        print(f"{status:6} {what}{': ' + detail if detail else ''}")

    line("info", "rulegate", __version__)
    line("info", "python", f"{platform.python_version()} on {platform.system()} {platform.machine()}")
    from importlib import metadata
    for dist in ("pysigma", "pysigma-backend-sqlite", "pysigma-pipeline-sysmon", "pyyaml"):
        try:
            line("ok", dist, metadata.version(dist))
        except metadata.PackageNotFoundError:
            problems += 1
            line("ERROR", dist, "not installed")
    try:
        line("ok", "evtx (optional)", metadata.version("evtx"))
    except metadata.PackageNotFoundError:
        line("warn", "evtx (optional)", "not installed: .evtx datasets need pip install 'rulegate[evtx]'")
    git = shutil.which("git")
    line("ok" if git else "warn", "git", git or "not found (compare --baseline-ref needs it)")
    cfg_path = Path(args.config)
    if not cfg_path.is_file():
        line("warn", "config", f"{cfg_path} not found (commands that measure need one)")
        return EXIT_ERROR if problems else 0
    try:
        cfg = _load_cfg(args.config)
        from .gate import all_scenarios, gate_settings
        settings = gate_settings(cfg)
        line("ok", "config", f"{cfg_path} (inconclusive policy {settings['inconclusive_policy']})")
        scenarios = all_scenarios(cfg)
        cached = sum(1 for s in scenarios if (Path(cfg.get("cache_dir", "data/cache")) / s.file).exists())
        line("ok", "attack scenarios", f"{len(scenarios)} pinned, {cached} in cache "
             f"({sum(s.split == 'heldout' for s in scenarios)} held-out)")
        for m in _public_manifests(cfg):
            line("ok", "benign corpus", f"{m.source}: {len(m.assets)} assets ({m.category})")
        cache = Path(cfg.get("cache_dir", "data/cache"))
        free = shutil.disk_usage(cache if cache.exists() else Path.cwd()).free
        line("ok" if free > 2e9 else "warn", "disk", f"{free / 1e9:.1f} GB free")
    except Exception as exc:  # noqa: BLE001 # reported as ERROR, never a PASS
        problems += 1
        line("ERROR", "config", f"{type(exc).__name__}: {exc}")
    return EXIT_ERROR if problems else 0


# --- demo ---------------------------------------------------------------------------------

def cmd_demo(args: argparse.Namespace) -> int:
    from .demo import run_demo
    return run_demo(Path(args.out), formats=_formats(args.format))


# --- v0.2 commands (unchanged behaviour) -------------------------------------------------

def _key(key_file: str | None) -> bytes:
    from .export import read_key_file
    if key_file:
        return read_key_file(key_file)
    return os.environ.get(KEY_ENV, "").strip().encode("utf-8")


def _utc(t: Any) -> str:
    return str(t.strftime("%Y-%m-%dT%H:%M:%SZ"))


def cmd_export(args: argparse.Namespace) -> int:
    from .export import ExportError, Pseudonymizer, export
    pseudonymizer = None
    try:
        if not args.no_pseudonymize:
            key = _key(args.key_file)
            if not key:
                print(f"ERROR pseudonymisation needs a key: pass --key-file or set {KEY_ENV}", file=sys.stderr)
                return EXIT_ERROR
            pseudonymizer = Pseudonymizer(key)
        res = export(args.input, args.output, pseudonymizer, overwrite=args.force)
    except (ExportError, OSError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return EXIT_ERROR
    state = f"pseudonymised, key id {res.key_id}" if res.key_id else "NOT pseudonymised"
    print(f"exported {res.count} events to {res.path} ({state})")
    print(f"  sha256  {res.sha256}")
    print("  hosts   " + (", ".join(f"{h} ({n} events)" for h, n in sorted(res.hosts.items())) or "-"))
    if res.first is not None and res.last is not None:
        span = (res.last - res.first).total_seconds() / 3600
        print(f"  events  {_utc(res.first)} -> {_utc(res.last)} ({span:.2f} h from first to last event)")
    if res.lookalike_accounts:
        print(f"WARNING {res.lookalike_accounts} account value(s) have a private domain containing AUTHORI/AUTORI: "
              "rules that filter SourceUser by substring skip them in raw data but not once pseudonymised, "
              "so FP measured on this export can be higher", file=sys.stderr)
    return 0


def cmd_lab_check(args: argparse.Namespace) -> int:
    from .export import ExportError, Pseudonymizer
    from .lab import LabError, check_lab, expand_records, load_host_record, pilot_manifest, render_lab
    try:
        key = _key(args.key_file)
        if not key:
            print(f"ERROR host tokens need the campaign key: pass --key-file or set {KEY_ENV}", file=sys.stderr)
            return EXIT_ERROR
        records = [load_host_record(path) for path in expand_records(args.records)]
        result = check_lab(records, Pseudonymizer(key))
    except (LabError, ExportError, OSError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(render_lab(result))
    if not result["ok"]:
        return 1
    if args.write_pilot:
        out = Path(args.write_pilot)
        if out.exists():
            print(f"ERROR {out} already exists; the split it fixes is not replaced", file=sys.stderr)
            return EXIT_ERROR
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(pilot_manifest(result), encoding="utf-8", newline="\n")
        print(f"wrote {out}: commit it before the pilot, so the split is fixed in history")
    return 0


def cmd_size(args: argparse.Namespace) -> int:
    from .sizing import render_sizing, size_pilot, sizing_exit_code
    result = size_pilot(_load_cfg(args.config), args.pilot)
    print(render_sizing(result))
    return sizing_exit_code(result)


def _log_path(cfg: dict[str, Any], override: str | None) -> Path:
    return Path(override or (cfg.get("testrun") or {}).get("log") or "reports/testrun-log.jsonl")


def cmd_test_run(args: argparse.Namespace) -> int:
    from .datasets import DatasetError
    from .report import render_markdown, write_reports
    from .testrun import TestRunError, run_test_evaluation
    cfg = _load_cfg(args.config)
    log_path = _log_path(cfg, args.log)
    try:
        completed, ev = run_test_evaluation(cfg, log_path)
    except KeyboardInterrupt:
        print(f"INTERRUPTED: recorded as aborted in {log_path}; no verdict", file=sys.stderr)
        return 130
    except (TestRunError, DatasetError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:  # noqa: BLE001 # reported as ERROR, never a PASS
        print(f"ERROR {type(exc).__name__}: {exc} (recorded as aborted in {log_path}; no verdict)",
              file=sys.stderr)
        return EXIT_ERROR
    if args.report:
        md, js = write_reports(ev, args.report)
        print(f"wrote {md} and {js}")
    print(render_markdown(ev))
    print(f"test run {completed['run_id']} recorded as final in {log_path}")
    print(f"commit {log_path} now: only committed records are protected against removal", file=sys.stderr)
    return int(completed["exit_code"])


def cmd_test_log(args: argparse.Namespace) -> int:
    from .testrun import TestRunLogError, log_anchor, render_log, runs
    try:
        path = _log_path(_load_cfg(args.config), args.log)
        state, _ = log_anchor(path)
        print(render_log(runs(path)))
        where = {"tracked": "tracked in Git", "untracked": "not tracked in Git"}.get(
            state, "outside any Git repository")
        print(f"\nLog {path}: {where}" + ("" if state == "tracked" else
              " (records can be removed without trace: commit the log after each run)"))
    except TestRunLogError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return EXIT_ERROR
    return 0


def cmd_ablate(args: argparse.Namespace) -> int:
    from .ablation import render_ablation, run_ablation
    from .datasets import DatasetError
    try:
        result = run_ablation(_load_cfg(args.config), args.manifest)
    except DatasetError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return EXIT_ERROR
    text = render_ablation(result)
    if args.report:
        md = Path(args.report)
        md.parent.mkdir(parents=True, exist_ok=True)
        md.write_text(text, encoding="utf-8")
        md.with_suffix(".json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(f"wrote {md} and {md.with_suffix('.json')}")
    print(text)
    return 0  # ablations never gate


# --- parser -------------------------------------------------------------------------------

def _verdict_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--dev", action="store_true",
                   help="tuning run: dev scenarios and benign dev data only (never the held-out data)")
    p.add_argument("--inconclusive-policy", choices=("strict", "fail", "warn"),
                   help="INCONCLUSIVE exits 3 (strict, default), 1 (fail) or 0 (warn)")
    p.add_argument("--report-dir", help="write reports to this folder")
    p.add_argument("--format", default="md,json,html,sarif",
                   help="report formats for --report-dir: md,json,html,sarif,summary (default md,json,html,sarif)")
    p.add_argument("--json", action="store_true", help="print the JSON result instead of Markdown")
    p.add_argument("--github-summary", action="store_true",
                   help="append a summary to $GITHUB_STEP_SUMMARY when it is set")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rulegate",
        description="Decide whether a Sigma rule change can be accepted: lost scenarios, new false "
                    "positives, and whether the data is sufficient to conclude.",
        epilog="Exit codes of evaluate, compare, ci: 0 PASS, 1 FAIL, 2 ERROR, 3 INCONCLUSIVE.")
    parser.add_argument("--version", action="version", version=f"rulegate {__version__}")
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="configuration file (default rulegate.yaml)")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    sub.add_parser("doctor", help="check the installation, the configuration and the data cache")

    p = sub.add_parser("validate", help="check rules: YAML, log source, field names, conversion (exit 0 or 2)")
    p.add_argument("rules", nargs="+")

    p = sub.add_parser("evaluate", help="absolute checks: recall and FP bounds, background alerts")
    p.add_argument("rules", nargs="*", help="rule files (default: the gating folder of the config)")
    _verdict_options(p)

    p = sub.add_parser("compare", help="differential gate: baseline vs candidate version of one rule")
    p.add_argument("--candidate", required=True, help="candidate rule file")
    p.add_argument("--baseline", help="baseline rule file")
    p.add_argument("--baseline-ref", help="Git revision holding the baseline at the candidate's path")
    p.add_argument("--repo", default=".", help="Git work tree for --baseline-ref (default .)")
    _verdict_options(p)

    p = sub.add_parser("ci", help="pull-request gate: compare every rule changed since a base revision")
    p.add_argument("--base-ref", required=True, help="Git revision to compare against, e.g. origin/main")
    p.add_argument("--rules-dir", help="folder of gated rules (default: rules.gating in the config)")
    p.add_argument("--repo", default=".", help="Git work tree (default .)")
    p.add_argument("--plan", action="store_true",
                   help="print the changed rules and gate inputs as JSON and exit 0, reading no rule or "
                        "dataset (needs_data tells a workflow whether to download the datasets)")
    _verdict_options(p)

    p = sub.add_parser("report", help="render a saved JSON result in another format")
    p.add_argument("result", help="JSON written by evaluate or compare")
    p.add_argument("--format", required=True, choices=("md", "json", "html", "sarif", "summary"))
    p.add_argument("--out", help="output file (default: standard output)")

    p = sub.add_parser("datasets", help="list, size, fetch, verify or prepare the pinned datasets")
    p.add_argument("action", choices=("list", "size", "fetch", "verify", "prepare"))
    p.add_argument("--split", choices=("dev", "heldout", "test"), help="limit to one split")
    p.add_argument("--attack-only", action="store_true", help="skip the benign corpora")
    p.add_argument("--delete-archives", action="store_true",
                   help="prepare: delete each benign archive once its prepared file is written")

    sub.add_parser("fetch", help="(v0.2 alias) download the attack scenarios and verify SHA-256")

    p = sub.add_parser("demo", help="deterministic demonstration on clearly labelled synthetic data")
    p.add_argument("--out", default="rulegate-demo", help="output folder (default rulegate-demo)")
    p.add_argument("--format", default="md,json,html,sarif", help="report formats")

    p = sub.add_parser("size", help="derive the collection duration from 24 h pilot exports")
    p.add_argument("--pilot", required=True, help="pilot manifest (see datasets/benign/pilot.example.yaml)")
    p = sub.add_parser("test-run", help="single v0.2 evaluation on the sealed lab test part, logged")
    p.add_argument("--report", help="Markdown report path; JSON is written next to it")
    p.add_argument("--log", help="test-run log (default: testrun.log in rulegate.yaml)")
    p = sub.add_parser("test-log", help="list test runs and their status (final, aborted, interrupted)")
    p.add_argument("--log", help="test-run log (default: testrun.log in rulegate.yaml)")
    p = sub.add_parser("ablate", help="rule ablations on the lab dev part only (never gates)")
    p.add_argument("--manifest", required=True, help="benign manifest holding dev datasets only")
    p.add_argument("--report", help="Markdown report path; JSON is written next to it")
    p = sub.add_parser("export", help="convert Sysmon event XML to JSON lines, pseudonymised")
    p.add_argument("input", help="event XML from lab/collect.ps1 or wevtutil qe ... /f:xml")
    p.add_argument("output", help="JSON lines file, or an existing folder to name the file after the host "
                                  "token (keep it under data/, which Git ignores)")
    p.add_argument("--key-file", help=f"pseudonymisation key file (or set {KEY_ENV}); keep it outside Git")
    p.add_argument("--no-pseudonymize", action="store_true",
                   help="keep real names (local debugging only; never package such output)")
    p.add_argument("--force", action="store_true", help="replace the output file if it exists")
    p = sub.add_parser("lab-check", help="P0 gate: compare the lab host records before the pilot")
    p.add_argument("records", nargs="+", help="<host>.host.json files from lab/check-host.ps1, or a folder")
    p.add_argument("--key-file", help=f"the pseudonymisation key of the campaign (or set {KEY_ENV})")
    p.add_argument("--write-pilot", metavar="PATH",
                   help="if the gate passes, write the pilot manifest skeleton with the split fixed "
                        "(never replaces a file)")
    return parser


COMMANDS: dict[str, Callable[[argparse.Namespace], int]] = {
    "doctor": cmd_doctor, "validate": cmd_validate, "evaluate": cmd_evaluate, "compare": cmd_compare, "ci": cmd_ci,
    "report": cmd_report, "datasets": cmd_datasets, "fetch": cmd_fetch, "demo": cmd_demo,
    "size": cmd_size, "test-run": cmd_test_run, "test-log": cmd_test_log, "ablate": cmd_ablate,
    "export": cmd_export, "lab-check": cmd_lab_check,
}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return COMMANDS[args.command](args)
    except UsageError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("INTERRUPTED: no verdict", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001 # an error never becomes a PASS
        print(f"ERROR {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_ERROR
