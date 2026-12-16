"""Parity between RuleGate's engine and a SIEM on the same events: which events each one flags.

RuleGate runs a Sigma rule through pySigma's SQLite backend. A SIEM runs the same rule converted
by another backend, on events parsed by its own forwarder, with its own field types and string
semantics. This tool measures whether the two flag the same events. It never talks to a SIEM.

    python tools/siem_parity.py prepare RULE EVENTS... --out DIR
    python tools/siem_parity.py compare DIR --alerts ALERTS --ingested INGESTED [--out DIR]

`prepare` runs the rule on the events (EVTX, JSON lines, .jsonl.gz or zip) and writes
`DIR/expected.json`: the key of every event and of every event the engine flags. The key is
(Computer, EventRecordID): a Windows forwarder keeps both, so the original files can be replayed
through the real collection chain and joined back. `compare` reads two exports from the SIEM, the
events its converted query returned (ALERTS) and every replayed event it holds (INGESTED), as CSV,
JSON lines or a JSON array, and compares them with the engine:

- ERROR (2): unreadable or inconsistent input, or an export holding events outside the replay;
- FAIL (1): the SIEM flags an event the engine does not, or misses one it holds and the engine flags;
- INCONCLUSIVE (3): no INGESTED export, events lost at ingestion, or a replay that cannot show a
  difference (the engine flags none or all of the events);
- PASS (0): both flag exactly the same events and the SIEM holds every replayed event.

docs/SIEM_ADAPTERS.md gives the procedure. No SIEM has been validated with it by this project.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections.abc import Iterable, Iterator
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

from rulegate.datasets import iter_events, sha256_file
from rulegate.engine import EVENT_KEY, load_events, run_rule

FORMAT = 1
EXIT = {"PASS": 0, "FAIL": 1, "ERROR": 2, "INCONCLUSIVE": 3}
LISTED = 50  # keys listed per difference in the reports


class ParityError(Exception):
    """Input that makes a comparison meaningless: reported as ERROR."""


def event_key(computer: Any, record: Any, where: str) -> str:
    """`computer|record`: host name in lower case (Windows names are case-insensitive), record as an integer."""
    name = str(computer or "").strip().lower()
    try:
        number = int(str(record).strip())
    except ValueError:
        raise ParityError(f"{where}: record id {record!r} is not an integer") from None
    if not name:
        raise ParityError(f"{where}: no computer name")
    return f"{name}|{number}"


def _versions() -> dict[str, str]:
    out = {}
    for package in ("rulegate", "pySigma", "pySigma-backend-sqlite", "pysigma-pipeline-sysmon"):
        try:
            out[package] = version(package)
        except PackageNotFoundError:
            out[package] = "unknown"
    return out


def prepare(rule: Path, inputs: list[Path]) -> dict[str, Any]:
    events: list[dict[str, Any]] = []
    for path in inputs:
        events += iter_events(path)
    keys: list[str] = []
    seen: set[str] = set()
    for index, event in enumerate(events):
        key = event_key(event.get("Computer"), event.get("EventRecordID"), f"event {index}")
        if key in seen:
            raise ParityError(f"event {index}: key {key} appears twice; a join on (Computer, EventRecordID) "
                              "needs unique events (remove the duplicate records first)")
        seen.add(key)
        keys.append(key)
    if not events:
        raise ParityError("no events in the input")
    conn, _ = load_events(events)
    flagged = sorted(keys[int(row[EVENT_KEY])] for row in run_rule(conn, rule))
    return {"format": FORMAT, "key": ["Computer", "EventRecordID"], "rule": rule.as_posix(),
            "rule_sha256": sha256_file(rule),
            "inputs": [{"file": p.as_posix(), "sha256": sha256_file(p)} for p in inputs],
            "events": sorted(keys), "flagged": flagged, "versions": _versions()}


def _field(row: dict[str, Any], name: str) -> Any:
    """A flat column (`winlog.record_id` as one key) or a path into nested objects."""
    if name in row:
        return row[name]
    value: Any = row
    for part in name.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def _rows(path: Path) -> Iterator[dict[str, Any]]:
    if path.suffix.lower() == ".csv":
        with path.open(encoding="utf-8-sig", newline="") as fh:
            yield from csv.DictReader(fh)
        return
    text = path.read_text(encoding="utf-8-sig").strip()
    if text.startswith("["):
        data = json.loads(text)
        if not all(isinstance(row, dict) for row in data):
            raise ParityError(f"{path}: every item of the JSON array must be an object")
        yield from data
        return
    for number, line in enumerate(text.splitlines(), 1):
        if line.strip():
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ParityError(f"{path}:{number}: not a JSON object")
            yield row


def read_export(path: Path, computer_field: str, record_field: str) -> set[str]:
    try:
        return {event_key(_field(row, computer_field), _field(row, record_field), f"{path} row {n}")
                for n, row in enumerate(_rows(path), 1)}
    except (OSError, ValueError, csv.Error) as exc:
        raise ParityError(f"{path}: {exc}") from None


def _listed(keys: Iterable[str]) -> dict[str, Any]:
    ordered = sorted(keys)
    return {"count": len(ordered), "keys": ordered[:LISTED]}


def compare(expected: dict[str, Any], alerts: set[str], ingested: set[str] | None) -> dict[str, Any]:
    if expected.get("format") != FORMAT:
        raise ParityError(f"expected.json has format {expected.get('format')!r}, this tool reads {FORMAT}")
    events, flagged = set(expected["events"]), set(expected["flagged"])
    outside = (alerts | (ingested or set())) - events
    if outside:
        raise ParityError(f"{len(outside)} exported event(s) are not in the replay (first: {sorted(outside)[0]}); "
                          "scope the SIEM search to the replayed data")
    held = events if ingested is None else ingested
    siem_only = alerts - flagged
    engine_only = (flagged - alerts) & held
    lost = events - held
    reasons = []
    if siem_only:
        reasons.append(f"the SIEM flags {len(siem_only)} event(s) that the engine does not")
    if engine_only and ingested is not None:
        reasons.append(f"the SIEM misses {len(engine_only)} event(s) that it holds and the engine flags")
    if reasons:
        verdict = "FAIL"
    else:
        if ingested is None and engine_only:
            reasons.append(f"the SIEM does not return {len(engine_only)} event(s) that the engine flags; without "
                           "the ingested export they cannot be told from events lost at ingestion")
        elif ingested is None:
            reasons.append("no export of the ingested events: events lost at ingestion would hide alerts")
        if lost:
            reasons.append(f"{len(lost)} replayed event(s) are not in the SIEM")
        if not flagged or flagged == events:
            reasons.append(f"the engine flags {len(flagged)} of {len(events)} events: the replay needs events "
                           "that match and events that do not")
        verdict = "INCONCLUSIVE" if reasons else "PASS"
        if verdict == "PASS":
            reasons.append(f"both flag the same {len(flagged)} of {len(events)} events")
    return {"verdict": verdict, "exit_code": EXIT[verdict], "reasons": reasons, "rule": expected["rule"],
            "rule_sha256": expected["rule_sha256"], "events": len(events), "engine_flagged": len(flagged),
            "siem_flagged": len(alerts), "ingested": None if ingested is None else len(ingested),
            "siem_only": _listed(siem_only), "engine_only": _listed(engine_only), "not_ingested": _listed(lost)}


def render(result: dict[str, Any]) -> str:
    lines = [f"# SIEM parity: {result['verdict']}", "",
             f"Rule `{result['rule']}` (SHA-256 {result['rule_sha256'][:12]}), {result['events']} replayed events.",
             "", *(f"- {r}" for r in result["reasons"]), "",
             "| | Events |", "|---|---:|",
             f"| flagged by the engine | {result['engine_flagged']} |",
             f"| flagged by the SIEM | {result['siem_flagged']} |",
             f"| held by the SIEM | {'not exported' if result['ingested'] is None else result['ingested']} |",
             f"| flagged by the SIEM only | {result['siem_only']['count']} |",
             f"| flagged by the engine only | {result['engine_only']['count']} |",
             f"| not ingested | {result['not_ingested']['count']} |", ""]
    for name in ("siem_only", "engine_only", "not_ingested"):
        if result[name]["keys"]:
            lines += [f"{name.replace('_', ' ')} (first {LISTED}): " + ", ".join(result[name]["keys"]), ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("prepare", help="run the rule on the events and write expected.json")
    p.add_argument("rule", type=Path)
    p.add_argument("events", type=Path, nargs="+")
    p.add_argument("--out", type=Path, required=True)
    c = sub.add_parser("compare", help="compare the SIEM's exports with expected.json")
    c.add_argument("prepared", type=Path, help="the folder written by prepare")
    c.add_argument("--alerts", type=Path, required=True, help="events returned by the converted query")
    c.add_argument("--ingested", type=Path, help="every replayed event the SIEM holds")
    c.add_argument("--computer-field", default="Computer", help="column or dotted path (e.g. winlog.computer_name)")
    c.add_argument("--record-field", default="EventRecordID", help="column or dotted path (e.g. winlog.record_id)")
    c.add_argument("--out", type=Path, help="write parity.json and parity.md here")
    args = parser.parse_args(argv)
    try:
        if args.command == "prepare":
            expected = prepare(args.rule, args.events)
            args.out.mkdir(parents=True, exist_ok=True)
            (args.out / "expected.json").write_text(json.dumps(expected, indent=2) + "\n", encoding="utf-8")
            print(f"{len(expected['events'])} events, {len(expected['flagged'])} flagged by the engine: "
                  f"{args.out / 'expected.json'}")
            return 0
        expected = json.loads((args.prepared / "expected.json").read_text(encoding="utf-8"))
        alerts = read_export(args.alerts, args.computer_field, args.record_field)
        ingested = (read_export(args.ingested, args.computer_field, args.record_field)
                    if args.ingested else None)
        result = compare(expected, alerts, ingested)
    except (ParityError, OSError, ValueError, KeyError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return EXIT["ERROR"]
    text = render(result)
    print(text)
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "parity.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        (args.out / "parity.md").write_text(text + "\n", encoding="utf-8")
    return int(result["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
