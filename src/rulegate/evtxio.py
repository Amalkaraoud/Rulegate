"""Read Windows EVTX files (untrusted input) into flat event dictionaries.

The parser is the ``evtx`` package (Rust ``evtx`` crate, MIT licence), an optional
dependency installed with ``pip install rulegate[evtx]``. It only parses records; it
never executes anything from the file.

Reader errors are data-quality facts, not crashes: the ``evtx`` iterator stops after a
corrupt record, so the record count read and the error are kept in a ``ReadReport``
that every report shows. Nothing is dropped silently.
"""

from __future__ import annotations

import json
import shutil
import tarfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from .datasets import DatasetError

MAX_REPORTED_ERRORS = 20


@dataclass
class ReadReport:
    """What happened while reading one source file."""

    source: str
    records: int = 0
    parse_errors: int = 0
    reader_errors: list[str] = field(default_factory=list)
    truncated: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {"source": self.source, "records": self.records, "parse_errors": self.parse_errors,
                "reader_errors": self.reader_errors, "truncated": self.truncated}


def _scalar(value: Any) -> Any:
    if isinstance(value, dict):
        if "#text" in value:
            return value["#text"]
        return json.dumps(value, sort_keys=True)
    if isinstance(value, list):
        return json.dumps(value, sort_keys=True)
    return value


def normalize_record(record: dict[str, Any]) -> dict[str, Any] | None:
    """Flatten one parsed EVTX record: System envelope fields plus EventData/UserData fields.

    Returns None when the record has no usable EventID.
    """
    event = record.get("Event")
    if not isinstance(event, dict):
        return None
    system = event.get("System") or {}
    try:
        event_id = int(_scalar(system.get("EventID")))
    except (TypeError, ValueError):
        return None
    out: dict[str, Any] = {
        "EventID": event_id,
        "Channel": system.get("Channel"),
        "Computer": system.get("Computer"),
        "EventRecordID": system.get("EventRecordID"),
    }
    provider = (system.get("Provider") or {}).get("#attributes") or {}
    if provider.get("Name"):
        out["Provider_Name"] = provider["Name"]
    created = (system.get("TimeCreated") or {}).get("#attributes") or {}
    if created.get("SystemTime"):
        out["TimeCreated"] = created["SystemTime"]
    data = event.get("EventData")
    if isinstance(data, dict):
        for key, value in data.items():
            if key == "#attributes":
                continue
            out.setdefault(key, _scalar(value))
    user_data = event.get("UserData")
    if isinstance(user_data, dict):
        for inner in user_data.values():
            if isinstance(inner, dict):
                for key, value in inner.items():
                    if key != "#attributes":
                        out.setdefault(key, _scalar(value))
    return out


def _parser(path: Path) -> Any:
    try:
        from evtx import PyEvtxParser
    except ImportError as exc:  # pragma: no cover - exercised only without the extra
        raise DatasetError(
            "reading .evtx files needs the optional EVTX parser: pip install 'rulegate[evtx]'"
        ) from exc
    return PyEvtxParser(str(path))


def iter_evtx(path: str | Path, report: ReadReport | None = None) -> Iterator[dict[str, Any]]:
    """Yield normalised events from an EVTX file, recording reader problems in ``report``."""
    path = Path(path)
    report = report if report is not None else ReadReport(path.name)
    records = _parser(path).records_json()
    while True:
        try:
            raw = next(records)
        except StopIteration:
            return
        except (RuntimeError, OSError, ValueError) as exc:
            # The Rust iterator cannot resume after a corrupt record: stop and say so.
            report.reader_errors.append(str(exc)[:300])
            report.truncated = True
            return
        report.records += 1
        try:
            event = normalize_record(json.loads(raw["data"]))
        except (ValueError, KeyError, TypeError):
            event = None
        if event is None:
            report.parse_errors += 1
            if len(report.reader_errors) < MAX_REPORTED_ERRORS:
                report.reader_errors.append(f"record {raw.get('event_record_id')}: no usable EventID")
            continue
        yield event


def extract_member(archive: str | Path, member_name: str, dest_dir: str | Path,
                   max_bytes: int) -> Path:
    """Extract one regular file from a .tar/.tgz archive, by exact path or by basename.

    Only the single named member is written, under ``dest_dir`` with a flat safe name, so a
    hostile archive cannot write elsewhere (no path traversal, no links). Fails before
    writing when the member is larger than ``max_bytes`` or the disk lacks room.
    """
    archive = Path(archive)
    dest = Path(dest_dir)
    with tarfile.open(archive, "r:*") as tf:
        candidates = [m for m in tf.getmembers()
                      if m.name == member_name or PurePosixPath(m.name).name == member_name]
        if len(candidates) != 1:
            raise DatasetError(f"{archive.name}: expected exactly one member named {member_name!r}, "
                               f"found {len(candidates)}")
        member = candidates[0]
        if not member.isfile():
            raise DatasetError(f"{archive.name}: member {member.name!r} is not a regular file")
        if member.size > max_bytes:
            raise DatasetError(f"{archive.name}: member {member.name!r} is {member.size:,} bytes, "
                               f"above the limit of {max_bytes:,} (raise datasets.max_extract_mb)")
        dest.mkdir(parents=True, exist_ok=True)
        free = shutil.disk_usage(dest).free
        if member.size > free:
            raise DatasetError(f"not enough disk space to extract {member.name!r}: needs "
                               f"{member.size:,} bytes, {free:,} free in {dest}")
        target = dest / PurePosixPath(member.name).name.replace("%", "_")
        src = tf.extractfile(member)
        if src is None:  # pragma: no cover - isfile() was checked
            raise DatasetError(f"{archive.name}: cannot read member {member.name!r}")
        with src, target.open("wb") as out:
            shutil.copyfileobj(src, out, 1 << 20)
    return target
