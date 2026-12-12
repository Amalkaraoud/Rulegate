"""RuleGate command line: `fetch` pinned datasets, `evaluate` rules against them, and the
benign corpus workflow (`lab-check`, `export`, `size`, `ablate`, `test-run`, `test-log`)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .ablation import render_ablation, run_ablation
from .datasets import DatasetError, fetch_scenario
from .evaluate import attack_scenarios, evaluate, load_config
from .export import ExportError, Pseudonymizer, export, read_key_file
from .lab import LabError, check_lab, expand_records, load_host_record, pilot_manifest, render_lab
from .report import render_markdown, write_reports
from .sizing import render_sizing, size_pilot, sizing_exit_code
from .testrun import TestRunError, TestRunLogError, render_log, run_test_evaluation, runs


def cmd_fetch(cfg) -> int:
    for s in attack_scenarios(cfg):
        try:
            path, status = fetch_scenario(s, cfg["cache_dir"])
        except DatasetError as exc:
            print(f"ERROR {exc}", file=sys.stderr)
            return 2
        print(f"{status:10} {s.id} -> {path} (sha256 ok)")
    return 0


def cmd_evaluate(cfg, report: str | None) -> int:
    try:
        ev = evaluate(cfg)
    except DatasetError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2
    if report:
        md, js = write_reports(ev, report)
        print(f"wrote {md} and {js}")
    print(render_markdown(ev))
    return ev["exit_code"]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="rulegate", description=__doc__)
    parser.add_argument("--version", action="version", version=f"rulegate {__version__}")
    parser.add_argument("--config", default="rulegate.yaml")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("fetch", help="download pinned attack datasets and verify SHA-256")
    p_eval = sub.add_parser("evaluate", help="measure recall and FP status; exit 1 if a gating rule fails")
    p_eval.add_argument("--report", help="Markdown report path; JSON is written next to it")
    p_size = sub.add_parser("size", help="derive the collection duration from 24 h pilot exports")
    p_size.add_argument("--pilot", required=True, help="pilot manifest (see datasets/benign/pilot.example.yaml)")
    p_run = sub.add_parser("test-run", help="single evaluation on the sealed test part, recorded in the test-run log")
    p_run.add_argument("--report", help="Markdown report path; JSON is written next to it")
    p_run.add_argument("--log", help="test-run log (default: testrun.log in rulegate.yaml)")
    p_log = sub.add_parser("test-log", help="list test runs and their status (final, aborted, interrupted)")
    p_log.add_argument("--log", help="test-run log (default: testrun.log in rulegate.yaml)")
    p_abl = sub.add_parser("ablate", help="rule ablations on the dev part only (never affects any exit code)")
    p_abl.add_argument("--manifest", required=True, help="benign manifest holding dev datasets only")
    p_abl.add_argument("--report", help="Markdown report path; JSON is written next to it")
    p_exp = sub.add_parser("export", help="convert Sysmon event XML to JSON lines, pseudonymised")
    p_exp.add_argument("input", help="event XML from lab/collect.ps1 or wevtutil qe ... /f:xml")
    p_exp.add_argument("output", help="JSON lines file, or an existing folder to name the file after the host "
                                      "token (keep it under data/, which Git ignores)")
    p_exp.add_argument("--key-file", help=f"pseudonymisation key file (or set {KEY_ENV}); keep it outside Git")
    p_exp.add_argument("--no-pseudonymize", action="store_true",
                       help="keep real names (local debugging only; never package such output)")
    p_exp.add_argument("--force", action="store_true", help="replace the output file if it exists")
    p_lab = sub.add_parser("lab-check", help="P0 gate: compare the lab host records before the pilot")
    p_lab.add_argument("records", nargs="+", help="<host>.host.json files from lab/check-host.ps1, or a folder")
    p_lab.add_argument("--key-file", help=f"the pseudonymisation key of the campaign (or set {KEY_ENV})")
    p_lab.add_argument("--write-pilot", metavar="PATH",
                       help="if the gate passes, write the pilot manifest skeleton with the split fixed "
                            "(never replaces a file)")
    return parser


KEY_ENV = "RULEGATE_PSEUDO_KEY"


def _key(key_file: str | None) -> bytes:
    """Pseudonymisation key from --key-file or the environment; empty if none."""
    if key_file:
        return read_key_file(key_file)
    return os.environ.get(KEY_ENV, "").strip().encode("utf-8")


def _utc(t) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def cmd_export(args) -> int:
    pseudonymizer = None
    try:
        if not args.no_pseudonymize:
            key = _key(args.key_file)
            if not key:
                print(f"ERROR pseudonymisation needs a key: pass --key-file or set {KEY_ENV}", file=sys.stderr)
                return 2
            pseudonymizer = Pseudonymizer(key)
        res = export(args.input, args.output, pseudonymizer, overwrite=args.force)
    except (ExportError, OSError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2
    state = f"pseudonymised, key id {res.key_id}" if res.key_id else "NOT pseudonymised"
    print(f"exported {res.count} events to {res.path} ({state})")
    print(f"  sha256  {res.sha256}")
    print("  hosts   " + (", ".join(f"{h} ({n} events)" for h, n in sorted(res.hosts.items())) or "-"))
    if res.first is not None:
        span = (res.last - res.first).total_seconds() / 3600
        print(f"  events  {_utc(res.first)} -> {_utc(res.last)} ({span:.2f} h from first to last event)")
    return 0


def cmd_lab_check(args) -> int:
    try:
        key = _key(args.key_file)
        if not key:
            print(f"ERROR host tokens need the campaign key: pass --key-file or set {KEY_ENV}", file=sys.stderr)
            return 2
        records = [load_host_record(path) for path in expand_records(args.records)]
        result = check_lab(records, Pseudonymizer(key))
    except (LabError, ExportError, OSError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2
    print(render_lab(result))
    if not result["ok"]:
        return 1
    if args.write_pilot:
        out = Path(args.write_pilot)
        if out.exists():
            print(f"ERROR {out} already exists; the split it fixes is not replaced", file=sys.stderr)
            return 2
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(pilot_manifest(result), encoding="utf-8", newline="\n")
        print(f"wrote {out}: commit it before the pilot, so the split is fixed in history")
    return 0


def cmd_size(cfg, pilot: str) -> int:
    try:
        result = size_pilot(cfg, pilot)
    except DatasetError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2
    print(render_sizing(result))
    return sizing_exit_code(result)


def _log_path(cfg, override: str | None) -> Path:
    return Path(override or (cfg.get("testrun") or {}).get("log") or "reports/testrun-log.jsonl")


def cmd_test_run(cfg, report: str | None, log: str | None) -> int:
    log_path = _log_path(cfg, log)
    try:
        completed, ev = run_test_evaluation(cfg, log_path)
    except KeyboardInterrupt:
        print(f"INTERRUPTED: recorded as aborted in {log_path}; no verdict", file=sys.stderr)
        return 130
    except (TestRunError, DatasetError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"ERROR {type(exc).__name__}: {exc} (recorded as aborted in {log_path}; no verdict)",
              file=sys.stderr)
        return 2
    # Results are shown only once the completed record is on disk.
    if report:
        md, js = write_reports(ev, report)
        print(f"wrote {md} and {js}")
    print(render_markdown(ev))
    print(f"test run {completed['run_id']} recorded as final in {log_path}")
    return completed["exit_code"]


def cmd_test_log(cfg, log: str | None) -> int:
    try:
        print(render_log(runs(_log_path(cfg, log))))
    except TestRunLogError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2
    return 0


def cmd_ablate(cfg, manifest: str, report: str | None) -> int:
    try:
        result = run_ablation(cfg, manifest)
    except DatasetError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2
    text = render_ablation(result)
    if report:
        md = Path(report)
        md.parent.mkdir(parents=True, exist_ok=True)
        md.write_text(text, encoding="utf-8")
        md.with_suffix(".json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(f"wrote {md} and {md.with_suffix('.json')}")
    print(text)
    return 0  # ablations never gate


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "export":
        return cmd_export(args)  # needs no config
    if args.command == "lab-check":
        return cmd_lab_check(args)  # needs no config
    cfg = load_config(args.config)
    if args.command == "fetch":
        return cmd_fetch(cfg)
    if args.command == "size":
        return cmd_size(cfg, args.pilot)
    if args.command == "test-run":
        return cmd_test_run(cfg, args.report, args.log)
    if args.command == "test-log":
        return cmd_test_log(cfg, args.log)
    if args.command == "ablate":
        return cmd_ablate(cfg, args.manifest, args.report)
    return cmd_evaluate(cfg, args.report)


if __name__ == "__main__":
    sys.exit(main())
