"""RuleGate command line: `fetch` pinned datasets, `evaluate` rules against them."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .datasets import DatasetError, fetch_scenario
from .evaluate import attack_scenarios, evaluate, load_config
from .export import ExportError, Pseudonymizer, export
from .report import render_markdown, write_reports
from .sizing import render_sizing, size_pilot, sizing_exit_code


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
    p_exp = sub.add_parser("export", help="convert wevtutil Sysmon XML to JSON lines, pseudonymised")
    p_exp.add_argument("input", help="XML from: wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml")
    p_exp.add_argument("output", help="JSON lines file (keep it under data/, which Git ignores)")
    p_exp.add_argument("--key-file", help=f"pseudonymisation key file (or set {KEY_ENV}); keep it outside Git")
    p_exp.add_argument("--no-pseudonymize", action="store_true",
                       help="keep real names (local debugging only; never package such output)")
    return parser


KEY_ENV = "RULEGATE_PSEUDO_KEY"


def cmd_export(args) -> int:
    pseudonymizer = None
    if not args.no_pseudonymize:
        if args.key_file:
            key = Path(args.key_file).read_bytes().strip()
        else:
            key = os.environ.get(KEY_ENV, "").encode("utf-8")
        if not key:
            print(f"ERROR pseudonymisation needs a key: pass --key-file or set {KEY_ENV}", file=sys.stderr)
            return 2
        pseudonymizer = Pseudonymizer(key)
    try:
        count = export(args.input, args.output, pseudonymizer)
    except (ExportError, OSError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2
    state = "pseudonymised" if pseudonymizer else "NOT pseudonymised"
    print(f"exported {count} events to {args.output} ({state})")
    return 0


def cmd_size(cfg, pilot: str) -> int:
    try:
        result = size_pilot(cfg, pilot)
    except DatasetError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2
    print(render_sizing(result))
    return sizing_exit_code(result)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "export":
        return cmd_export(args)  # needs no config
    cfg = load_config(args.config)
    if args.command == "fetch":
        return cmd_fetch(cfg)
    if args.command == "size":
        return cmd_size(cfg, args.pilot)
    return cmd_evaluate(cfg, args.report)


if __name__ == "__main__":
    sys.exit(main())
