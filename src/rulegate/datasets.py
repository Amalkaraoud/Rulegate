"""Pinned dataset manifest loading, verified download and event iteration."""

from __future__ import annotations

import hashlib
import io
import json
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

import yaml

SOURCE_TYPES = ("public_attack", "benign_lab", "synthetic")


class DatasetError(Exception):
    """Base error for dataset problems."""


class DatasetIntegrityError(DatasetError):
    """A downloaded or cached file does not match its pinned SHA-256."""


@dataclass
class Scenario:
    id: str
    file: str
    sha256: str
    source_type: str
    technique: str
    url: str
    expected: list[dict[str, Any]] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)


def load_manifest(path: str | Path) -> list[Scenario]:
    """Parse a manifest into scenarios. Expected events are field criteria only."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    base_url = data["base_url"].rstrip("/") + "/"
    scenarios = []
    for entry in data["scenarios"]:
        source_type = entry["source_type"]
        if source_type not in SOURCE_TYPES:
            raise DatasetError(f"{entry['id']}: unknown source_type {source_type!r}")
        sha = entry["sha256"].lower()
        if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            raise DatasetError(f"{entry['id']}: sha256 is not a 64-char hex digest")
        # Manifest-level provenance (source, license, commit) is inherited by each scenario.
        meta = {k: data[k] for k in ("source", "source_url", "license", "commit") if k in data}
        meta.update({k: v for k, v in entry.items()
                     if k not in ("id", "file", "sha256", "source_type", "technique", "expected")})
        scenarios.append(Scenario(
            id=entry["id"],
            file=entry["file"],
            sha256=sha,
            source_type=source_type,
            technique=entry["technique"],
            url=base_url + entry["file"],
            expected=entry.get("expected", []),
            meta=meta,
        ))
    return scenarios


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_scenario(
    scenario: Scenario,
    cache_dir: str | Path,
    opener: Callable[[str], Any] = urllib.request.urlopen,
) -> tuple[Path, str]:
    """Download one scenario file into the cache and verify it.

    Returns (path, status) where status is "cached" or "downloaded".
    A file already present with the right digest is never downloaded again.
    """
    cache = Path(cache_dir)
    cache.mkdir(parents=True, exist_ok=True)
    target = cache / scenario.file
    if target.exists() and sha256_file(target) == scenario.sha256:
        return target, "cached"

    tmp = target.with_suffix(target.suffix + ".part")
    try:
        with opener(scenario.url) as resp, tmp.open("wb") as out:
            for chunk in iter(lambda: resp.read(1 << 20), b""):
                out.write(chunk)
        actual = sha256_file(tmp)
        if actual != scenario.sha256:
            raise DatasetIntegrityError(
                f"SHA-256 mismatch for {scenario.file} ({scenario.id}): "
                f"expected {scenario.sha256}, got {actual}. "
                f"The file was not saved. Source: {scenario.url}"
            )
        tmp.replace(target)
    finally:
        if tmp.exists():
            tmp.unlink()
    return target, "downloaded"


def cached_path(scenario: Scenario, cache_dir: str | Path) -> Path:
    """Return the verified cached file, or raise if it is missing or altered."""
    path = Path(cache_dir) / scenario.file
    if not path.exists():
        raise DatasetError(f"{scenario.file} is not cached; run `python -m rulegate fetch`")
    actual = sha256_file(path)
    if actual != scenario.sha256:
        raise DatasetIntegrityError(
            f"Cached {scenario.file} does not match its pin: expected "
            f"{scenario.sha256}, got {actual}. Delete it and fetch again."
        )
    return path


def iter_jsonl(stream: io.TextIOBase) -> Iterator[dict[str, Any]]:
    for line in stream:
        line = line.strip()
        if line:
            yield json.loads(line)


def iter_events(path: str | Path) -> Iterator[dict[str, Any]]:
    """Yield events from a .jsonl file or from every .json/.jsonl member of a zip.

    Zip members are read in memory; nothing is extracted to disk.
    """
    path = Path(path)
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as zf:
            for name in sorted(zf.namelist()):
                if name.endswith((".json", ".jsonl")) and not name.startswith("__MACOSX"):
                    with zf.open(name) as raw:
                        yield from iter_jsonl(io.TextIOWrapper(raw, encoding="utf-8"))
    else:
        with path.open(encoding="utf-8") as fh:
            yield from iter_jsonl(fh)
