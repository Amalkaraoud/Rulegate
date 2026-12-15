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
* Every loaded event gets a hidden integer identity (``EVENT_KEY``, its position in
  the input). A rule may convert to several queries (a Sigma ``condition`` list gives
  one query per item) whose results overlap; ``run_rule`` returns each event once,
  by that identity. Two distinct events with identical fields keep distinct
  identities, so a duplicate record in the data is never merged by accident.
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

from .safeio import check_yaml_text, read_text_limited

TABLE = "logs"  # the sqlite backend's default table name
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
_NO_SUCH_COLUMN = re.compile(r"no such column: (?:[\w\"]+\.)?\"?([^\"\s]+)\"?")
_MAX_MISSING_COLUMNS = 64
EVENT_KEY = "_rulegate_event"  # hidden per-event identity column (position in the loaded input)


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
            if key.lower() == EVENT_KEY:
                raise ValueError(f"event field {key!r} is reserved by RuleGate for the event identity")
            name = canonical.setdefault(key.lower(), key)
            value = _normalise(raw)
            # Merge case-only duplicates: keep the first non-null value.
            if row.get(name) is None:
                row[name] = value
        rows.append(row)

    for index, row in enumerate(rows):
        row[EVENT_KEY] = index
    columns = [*canonical.values(), EVENT_KEY]
    integer_cols = {
        col for col in columns
        if any(r.get(col) is not None for r in rows)
        and all(r.get(col) is None or _is_int(r[col]) for r in rows)
    } | {EVENT_KEY}

    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    col_defs = [
        f"{quote_ident(c)} INTEGER" if c in integer_cols else f"{quote_ident(c)} TEXT COLLATE NOCASE"
        for c in columns
    ]
    conn.execute(f"CREATE TABLE {TABLE} ({', '.join(col_defs)})")

    if rows:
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


def _rule_text(path: str | Path) -> str:
    text = read_text_limited(path)
    check_yaml_text(text, source=Path(path).name)
    return text


def load_rule(path: str | Path) -> SigmaRule:
    return SigmaRule.from_yaml(_rule_text(path))


def convert_rule(path_or_yaml: str | Path) -> list[str]:
    """Convert a Sigma rule (file path or YAML text) to SQLite queries."""
    if isinstance(path_or_yaml, Path) or ("\n" not in path_or_yaml and Path(path_or_yaml).is_file()):
        text = _rule_text(path_or_yaml)
    else:
        text = path_or_yaml  # YAML built in memory by RuleGate itself (ablation variants), not a file
    queries: list[str] = make_backend().convert(SigmaCollection.from_yaml(text))
    return queries


def _existing_columns(conn: sqlite3.Connection) -> set[str]:
    return {r[1].lower() for r in conn.execute(f"PRAGMA table_info({TABLE})")}


_READ_ONLY_ACTIONS = frozenset({sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION})


def _read_only(action: int, arg1: str | None, *_: str | None) -> int:
    """SQLite authorizer: a converted rule may only read the events table (SELECT, column reads, functions)."""
    if action in _READ_ONLY_ACTIONS and (action != sqlite3.SQLITE_READ or (arg1 or "").lower() == TABLE):
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _execute_read_only(conn: sqlite3.Connection, query: str) -> list[dict[str, Any]]:
    """Run a generated query under the read-only authorizer (defence in depth: pySigma output is trusted
    to escape values, but a query that writes, attaches a file or reads another table is refused)."""
    conn.set_authorizer(_read_only)
    try:
        return [dict(r) for r in conn.execute(query)]
    finally:
        conn.set_authorizer(None)


def run_query(conn: sqlite3.Connection, query: str) -> list[dict[str, Any]]:
    """Run one query, adding all-NULL columns for fields the data does not have."""
    for _ in range(_MAX_MISSING_COLUMNS):
        try:
            return _execute_read_only(conn, query)
        except sqlite3.OperationalError as exc:
            match = _NO_SUCH_COLUMN.search(str(exc))
            if not match or match.group(1).lower() in _existing_columns(conn):
                raise
            conn.execute(f"ALTER TABLE {TABLE} ADD COLUMN {quote_ident(match.group(1))} TEXT COLLATE NOCASE")
    raise RuntimeError(f"query references more than {_MAX_MISSING_COLUMNS} missing columns")


def run_rule(conn: sqlite3.Connection, rule: str | Path, queries: list[str] | None = None) -> list[dict[str, Any]]:
    """Return the events (as dicts) on which the rule alerts, each event once.

    The union of the rule's queries is taken by event identity (``EVENT_KEY``), in the
    order events are first returned; an event matched by two queries counts once.
    """
    results: list[dict[str, Any]] = []
    seen: set[int] = set()
    for query in queries if queries is not None else convert_rule(rule):
        for row in run_query(conn, query):
            key = row.get(EVENT_KEY)
            if not isinstance(key, int):  # a query that does not return whole rows cannot be counted
                raise RuntimeError(f"query result has no {EVENT_KEY} identity column: {query[:120]}")
            if key not in seen:
                seen.add(key)
                results.append(row)
    return results
