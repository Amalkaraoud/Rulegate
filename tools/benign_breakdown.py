"""Alerts of two rule versions on the public benign corpus, by split and source process.

    python tools/benign_breakdown.py --baseline-ref 543afb4 --rule rules/rulegate/lsass_suspicious_access.yml

The baseline is read from Git at --baseline-ref, the candidate from the working tree. Needs the
prepared public benign corpus (`rulegate datasets fetch` and `prepare`). Prints, for each split,
the alerts of each version grouped by the file name of SourceImage, so that a change in a total
can be traced to the processes behind it. Read-only: it writes nothing unless --json is given.
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml

from rulegate.corpora import iter_prepared, load_public_manifest, prepared_paths
from rulegate.engine import load_events, run_rule
from rulegate.gate import GateError, read_rule_at_ref


def process(event: dict[str, Any]) -> str:
    return str(event.get("SourceImage") or "(none)").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def breakdown(cfg: dict[str, Any], baseline: Path, candidate: Path) -> dict[str, Any]:
    benign = cfg.get("benign") or {}
    out: dict[str, Any] = {}
    for manifest_path in benign.get("public_manifests") or []:
        manifest = load_public_manifest(manifest_path)
        for asset in manifest.assets:
            data, _meta = prepared_paths(asset, benign.get("public_cache_dir", "data/cache/public"))
            if not data.is_file():
                raise SystemExit(f"{data} is missing: run `rulegate datasets fetch` and `prepare` first")
            events = list(iter_prepared(data))
            conn, count = load_events(events)
            split = out.setdefault(asset.split, {"events": 0, "baseline": collections.Counter(),
                                                 "candidate": collections.Counter()})
            split["events"] += count
            split["baseline"].update(process(r) for r in run_rule(conn, baseline))
            split["candidate"].update(process(r) for r in run_rule(conn, candidate))
            conn.close()
    return out


def render(result: dict[str, Any], top: int) -> str:
    lines = []
    for split, data in sorted(result.items()):
        base, cand = data["baseline"], data["candidate"]
        total_b, total_c = sum(base.values()), sum(cand.values())
        lines += [f"## {split}: {data['events']:,} events, baseline {total_b:,} alerts, candidate {total_c:,}", "",
                  "| Source process | Baseline | Candidate | Change | Share of the baseline |",
                  "|---|---:|---:|---:|---:|"]
        names = sorted(set(base) | set(cand), key=lambda n: (-base[n], -cand[n], n))
        for name in names[:top]:
            share = f"{100 * base[name] / total_b:.2f} %" if total_b else "n/a"
            lines.append(f"| {name} | {base[name]:,} | {cand[name]:,} | {cand[name] - base[name]:+,} | {share} |")
        if len(names) > top:
            rest_b = sum(base[n] for n in names[top:])
            rest_c = sum(cand[n] for n in names[top:])
            lines.append(f"| {len(names) - top} other processes | {rest_b:,} | {rest_c:,} | {rest_c - rest_b:+,} | |")
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", default="rulegate.yaml")
    parser.add_argument("--rule", required=True, help="candidate rule file (working tree)")
    parser.add_argument("--baseline-ref", required=True, help="Git revision holding the baseline version")
    parser.add_argument("--top", type=int, default=12)
    parser.add_argument("--json", help="also write the counts to this file")
    args = parser.parse_args(argv)
    cfg = yaml.safe_load(Path(args.config).read_text(encoding="utf-8"))
    try:
        text = read_rule_at_ref(args.baseline_ref, Path(args.rule))
    except GateError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if text is None:
        print(f"error: {args.rule} does not exist at {args.baseline_ref}", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as tmp:
        baseline = Path(tmp) / "baseline.yml"
        baseline.write_text(text, encoding="utf-8")
        result = breakdown(cfg, baseline, Path(args.rule))
    print(render(result, args.top))
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
