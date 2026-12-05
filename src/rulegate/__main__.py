"""RuleGate command line: `fetch` pinned datasets, `evaluate` rules against them."""

from __future__ import annotations

import argparse
import datetime as dt
import sys
from pathlib import Path
from typing import Any

import yaml

from . import __version__
from .datasets import DatasetError, Scenario, cached_path, fetch_scenario, iter_events, load_manifest
from .engine import convert_rule, load_events, load_rule, run_rule
from .metrics import fp_status, recall, score_scenario
from .report import render_markdown, write_reports


def load_config(path: str | Path) -> dict[str, Any]:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def all_scenarios(cfg: dict[str, Any]) -> list[Scenario]:
    return [s for m in cfg["manifests"] for s in load_manifest(m)]


def cmd_fetch(cfg: dict[str, Any]) -> int:
    for s in all_scenarios(cfg):
        try:
            path, status = fetch_scenario(s, cfg["cache_dir"])
        except DatasetError as exc:
            print(f"ERROR {exc}", file=sys.stderr)
            return 2
        print(f"{status:10} {s.id} -> {path} (sha256 ok)")
    return 0


def _applies(rule_tags: set[str], scenario: Scenario) -> bool:
    return f"attack.{scenario.technique.lower()}" in rule_tags


def evaluate(cfg: dict[str, Any]) -> dict[str, Any]:
    th = cfg["thresholds"]
    scenarios = all_scenarios(cfg)
    rule_files = [(p, "gating") for p in sorted(Path(cfg["rules"]["gating"]).glob("*.yml"))]
    rule_files += [(p, "reference") for p in sorted(Path(cfg["rules"]["reference"]).glob("*.yml"))]

    rules: list[dict[str, Any]] = []
    for path, role in rule_files:
        entry: dict[str, Any] = {"file": path.as_posix(), "role": role, "error": None,
                                 "by_source": {}, "_scored": {}, "benign_alerts": 0}
        try:
            rule = load_rule(path)
            entry["title"] = rule.title
            entry["_tags"] = {str(t).lower() for t in rule.tags}
            entry["_queries"] = convert_rule(path)
        except Exception as exc:  # report, do not crash the whole run
            entry["error"] = f"{type(exc).__name__}: {exc}"
        rules.append(entry)

    scenario_info = []
    benign_events = 0
    for s in scenarios:
        conn, n = load_events(iter_events(cached_path(s, cfg["cache_dir"])))
        scenario_info.append({"id": s.id, "source_type": s.source_type, "technique": s.technique,
                              "events": n, "sha256": s.sha256, "url": s.url, **{
                                  k: str(v) for k, v in s.meta.items() if k in ("source", "author", "license", "title")}})
        if s.source_type == "benign_lab":
            benign_events += n
        for entry in rules:
            if entry["error"]:
                continue
            try:
                alerts = run_rule(conn, entry["file"], entry["_queries"])
            except Exception as exc:
                entry["error"] = f"{type(exc).__name__} on {s.id}: {exc}"
                continue
            if s.source_type == "benign_lab":
                entry["benign_alerts"] += len(alerts)
            elif _applies(entry["_tags"], s):
                entry["_scored"].setdefault(s.source_type, []).append(score_scenario(s.id, alerts, s.expected))
        conn.close()

    exit_code = 0
    for entry in rules:
        fp = fp_status(entry["benign_alerts"], benign_events, th["fp_per_10k_max"], th["min_benign_events"])
        entry["fp"] = vars(fp)
        for source, results in entry.pop("_scored").items():
            rc = recall(results)
            entry["by_source"][source] = {
                "detected": rc.detected, "applicable": rc.applicable, "recall": rc.ratio,
                "recall_display": rc.display(), "recall_status": rc.status(th["recall_min"]),
                "scenarios": [dict(vars(r), unexpected_alerts=r.unexpected_alerts) for r in results],
            }
        for key in ("_tags", "_queries"):
            entry.pop(key, None)
        if entry["role"] == "gating":
            # Gate on real attack data only; a missing measurement fails closed.
            real = entry["by_source"].get("public_attack")
            if entry["error"] or real is None or real["recall_status"] != "PASS":
                exit_code = 1

    return {
        "title": "T1003.001 LSASS memory access (Sysmon EID 10)",
        "version": __version__,
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "thresholds": th,
        "scenarios": scenario_info,
        "rules": rules,
        "exit_code": exit_code,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="rulegate", description=__doc__)
    parser.add_argument("--config", default="rulegate.yaml")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("fetch", help="download pinned datasets and verify SHA-256")
    p_eval = sub.add_parser("evaluate", help="measure recall and FP status")
    p_eval.add_argument("--report", help="Markdown report path; JSON is written next to it")
    args = parser.parse_args(argv)
    cfg = load_config(args.config)

    if args.command == "fetch":
        return cmd_fetch(cfg)
    try:
        ev = evaluate(cfg)
    except DatasetError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2
    if args.report:
        md, js = write_reports(ev, args.report)
        print(f"wrote {md} and {js}")
    print(render_markdown(ev))
    return ev["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
