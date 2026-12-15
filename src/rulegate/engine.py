"""Load JSON events into in-memory SQLite and run Sigma rules converted by pySigma.

Design choices, each guarding against a silent measurement error:

* Integer columns stay INTEGER. If EventID were stored as untyped text, the
  generated ``EventID=10`` would match nothing and recall would drop to 0
  without any error.
* Text columns are declared ``COLLATE NOCASE``. Sigma compares strings
  case-insensitively, but SQLite's ``=`` is case-sensitive by default, so
  ``GrantedAccess='0x1fffff'`` would miss an event logged as ``0x1FFFFF``.
* Field names that differ only by case (ProcessId / ProcessID) are merged into
  one column, because SQLite column names are case-insensitive and
  ``CREATE TABLE`` would fail on the duplicate.
* A field a rule references but the data lacks (e.g. SourceUser) is added as an
  all-NULL column instead of letting SQLite raise "no such column".
* The Sysmon pipeline only adds an EventID condition; RuleGate also requires
  ``Channel = Microsoft-Windows-Sysmon/Operational`` so that an EventID 10 from
  another channel never matches.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from sigma.backends.sqlite import sqliteBackend  # type: ignore[attr-defined]
from sigma.collection import SigmaCollection
from sigma.pipelines.sysmon import sysmon_pipeline  # type: ignore[attr-defined]
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import AddConditionTransformation
from sigma.rule import SigmaRule

TABLE = "logs"  # the sqlite backend's default table name
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
_NO_SUCH_COLUMN = re.compile(r"no such column: (?:[\w\"]+\.)?\"?([^\"\s]+)\"?")
_MAX_MISSING_COLUMNS = 64


def quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _is_int(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    if isinstance(value, str):
        try:
            return str(int(value)) == value  # rejects "007", "1.0", "0x10"
        except ValueError:
            return False
    return False


def _normalise(value: Any) -> Any:
    """Turn a JSON value into something SQLite can store."""
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True)
    return value


def load_events(events: Iterable[dict[str, Any]]) -> tuple[sqlite3.Connection, int]:
    """Create an in-memory SQLite table holding the events. Returns (conn, count)."""
    canonical: dict[str, str] = {}  # lower-case name -> first spelling seen
    rows: list[dict[str, Any]] = []
    for event in events:
        row: dict[str, Any] = {}
        for key, raw in event.items():
            name = canonical.setdefault(key.lower(), key)
            value = _normalise(raw)
            # Merge case-only duplicates: keep the first non-null value.
            if row.get(name) is None:
                row[name] = value
        rows.append(row)

    columns = list(canonical.values())
    integer_cols = {
        col for col in columns
        if any(r.get(col) is not None for r in rows)
        and all(r.get(col) is None or _is_int(r[col]) for r in rows)
    }

    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    col_defs = [
        f"{quote_ident(c)} INTEGER" if c in integer_cols else f"{quote_ident(c)} TEXT COLLATE NOCASE"
        for c in columns
    ] or ['"_empty" TEXT']
    conn.execute(f"CREATE TABLE {TABLE} ({', '.join(col_defs)})")

    if columns:
        placeholders = ", ".join("?" for _ in columns)
        insert = f"INSERT INTO {TABLE} ({', '.join(map(quote_ident, columns))}) VALUES ({placeholders})"  # noqa: S608 # identifiers quoted, values bound

        def coerce(col: str, value: Any) -> Any:
            if value is None:
                return None
            if col in integer_cols:
                return int(value)
            return str(value)

        conn.executemany(insert, ([coerce(c, r.get(c)) for c in columns] for r in rows))
    conn.commit()
    return conn, len(rows)


def channel_pipeline() -> ProcessingPipeline:
    """Require the Sysmon channel, after the Sysmon pipeline set service=sysmon."""
    return ProcessingPipeline(
        name="RuleGate: require Sysmon channel",
        priority=20,
        items=[
            ProcessingItem(
                identifier="rulegate_sysmon_channel",
                transformation=AddConditionTransformation({"Channel": SYSMON_CHANNEL}),
                rule_conditions=[LogsourceCondition(product="windows", service="sysmon")],
            )
        ],
    )


def make_backend() -> sqliteBackend:
    return sqliteBackend(processing_pipeline=sysmon_pipeline() + channel_pipeline())  # type: ignore[no-untyped-call]


def load_rule(path: str | Path) -> SigmaRule:
    return SigmaRule.from_yaml(Path(path).read_text(encoding="utf-8"))


def convert_rule(path_or_yaml: str | Path) -> list[str]:
    """Convert a Sigma rule (file path or YAML text) to SQLite queries."""
    if isinstance(path_or_yaml, Path) or ("\n" not in path_or_yaml and Path(path_or_yaml).is_file()):
        text = Path(path_or_yaml).read_text(encoding="utf-8")
    else:
        text = path_or_yaml
    queries: list[str] = make_backend().convert(SigmaCollection.from_yaml(text))
    return queries


def _existing_columns(conn: sqlite3.Connection) -> set[str]:
    return {r[1].lower() for r in conn.execute(f"PRAGMA table_info({TABLE})")}


def run_query(conn: sqlite3.Connection, query: str) -> list[dict[str, Any]]:
    """Run one query, adding all-NULL columns for fields the data does not have."""
    for _ in range(_MAX_MISSING_COLUMNS):
        try:
            return [dict(r) for r in conn.execute(query)]
        except sqlite3.OperationalError as exc:
            match = _NO_SUCH_COLUMN.search(str(exc))
            if not match or match.group(1).lower() in _existing_columns(conn):
                raise
            conn.execute(f"ALTER TABLE {TABLE} ADD COLUMN {quote_ident(match.group(1))} TEXT COLLATE NOCASE")
    raise RuntimeError(f"query references more than {_MAX_MISSING_COLUMNS} missing columns")


def run_rule(conn: sqlite3.Connection, rule: str | Path, queries: list[str] | None = None) -> list[dict[str, Any]]:
    """Return the events (as dicts) on which the rule alerts."""
    results: list[dict[str, Any]] = []
    for query in queries if queries is not None else convert_rule(rule):
        results.extend(run_query(conn, query))
    return results
