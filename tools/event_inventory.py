"""Count Sysmon events per file and Event ID, and the process creations whose command line matches a pattern.

    python tools/event_inventory.py data/cache/* --pattern "procdump|comsvcs|minidump" --json inventory.json

Used by docs/research/SYSMON_EID1_STUDY.md to size the evidence for an EID 1 (process creation)
gate before building one. It prints counts only. --show also prints the matching command lines:
reading them on held-out files makes those files no longer blind for any rule written afterwards,
so it is refused on any file that an attack manifest (--manifest, default datasets/attack/*.yaml)
declares in the held-out split.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from rulegate.datasets import iter_events, load_manifest
from rulegate.engine import SYSMON_CHANNEL


def inventory(path: Path, pattern: re.Pattern[str] | None) -> dict[str, Any]:
    counts: Counter[int] = Counter()
    matches: list[str] = []
    for event in iter_events(path):
        lower = {str(k).lower(): v for k, v in event.items()}
        if str(lower.get("channel", "")).lower() != SYSMON_CHANNEL.lower():
            continue
        try:
            eid = int(str(lower.get("eventid")))
        except ValueError:
            continue
        counts[eid] += 1
        if eid == 1 and pattern is not None:
            text = f"{lower.get('commandline', '')} | {lower.get('image', '')}"
            if pattern.search(text):
                matches.append(text)
    return {"file": path.name, "eid": dict(sorted(counts.items())), "eid1_matching": len(matches),
            "_lines": matches}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("files", type=Path, nargs="+")
    parser.add_argument("--pattern", help="regular expression, case-insensitive, on CommandLine and Image of EID 1")
    parser.add_argument("--show", action="store_true", help="print the matching command lines (dev files only)")
    parser.add_argument("--manifest", type=Path, action="append", default=[],
                        help="attack manifest naming the held-out files (default: datasets/attack/*.yaml)")
    parser.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    pattern = re.compile(args.pattern, re.IGNORECASE) if args.pattern else None
    files = sorted(p for p in args.files if p.is_file())
    if args.show:
        manifests = args.manifest or sorted(Path("datasets/attack").glob("*.yaml"))
        heldout = {s.file for m in manifests for s in load_manifest(m) if s.split == "heldout"}
        blind = [p.name for p in files if p.name in heldout]
        if blind:
            print(f"ERROR --show would reveal held-out data: {', '.join(blind)}", file=sys.stderr)
            return 2
    rows = []
    for path in files:
        try:
            row = inventory(path, pattern)
        except (OSError, ValueError) as exc:
            print(f"ERROR {path}: {exc}", file=sys.stderr)
            return 2
        lines = row.pop("_lines")
        rows.append(row)
        print(f"{row['file']}: " + ", ".join(f"EID {k}: {v}" for k, v in row["eid"].items())
              + (f"; EID 1 matching: {row['eid1_matching']}" if pattern else ""))
        if args.show:
            for line in lines:
                print(f"    {line}")
    total: Counter[int] = Counter()
    for row in rows:
        total.update(row["eid"])
    summary = {"files": len(rows), "eid": dict(sorted(total.items())),
               "eid1_matching": sum(r["eid1_matching"] for r in rows),
               "files_with_eid1_matching": sum(1 for r in rows if r["eid1_matching"]), "rows": rows}
    print(f"total: {summary['files']} files, EID 1: {total[1]}, EID 10: {total[10]}"
          + (f", EID 1 matching: {summary['eid1_matching']} in {summary['files_with_eid1_matching']} files"
             if pattern else ""))
    if args.json:
        args.json.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
