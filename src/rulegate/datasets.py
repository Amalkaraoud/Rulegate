"""Pinned dataset manifest loading, verified download and event iteration."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .safeio import load_yaml_file

SOURCE_TYPES = ("public_attack", "benign_lab", "synthetic")
SCENARIO_SPLITS = ("dev", "heldout")
DEFAULT_TIMEOUT_S = 60.0
DEFAULT_MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024
# Keys of a scenario entry that are not copied into Scenario.meta.
_SCENARIO_KEYS = ("id", "file", "path", "sha256", "source_type", "technique", "expected",
                  "must_not_alert", "ambiguous", "split", "cluster", "size")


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
    split: str = "dev"
    cluster: str = ""
    must_not_alert: list[dict[str, Any]] = field(default_factory=list)
    ambiguous: list[dict[str, Any]] = field(default_factory=list)
    size: int | None = None  # declared download size in bytes, when the manifest gives it
    manifest: str = ""

    def __post_init__(self) -> None:
        if not self.cluster:
            self.cluster = self.id


def _criteria_list(value: Any, where: str) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(c, dict) and c for c in value):
        raise DatasetError(f"{where}: expected a list of non-empty field-criteria mappings")
    return value


def load_manifest(path: str | Path) -> list[Scenario]:
    """Parse a manifest into scenarios. Expected events are field criteria only.

    Manifest keys (all optional except base_url and scenarios): ``split`` (dev or heldout,
    default dev), ``defaults`` (``must_not_alert`` and ``ambiguous`` criteria inherited by
    every scenario), provenance (source, source_url, license, commit). Scenario keys:
    ``id``, ``file`` (cache name), ``path`` (path under base_url when it differs from
    ``file``; URL-quoted, so spaces are allowed), ``sha256``, ``source_type``,
    ``technique``, ``expected``, ``must_not_alert``, ``ambiguous``, ``cluster``, ``size``.
    """
    data = load_yaml_file(path)
    if not isinstance(data, dict) or "scenarios" not in data or "base_url" not in data:
        raise DatasetError(f"{path}: a manifest needs base_url and scenarios")
    base_url = data["base_url"].rstrip("/") + "/"
    if not base_url.startswith(("https://", "file://")):
        raise DatasetError(f"{path}: base_url must use https (or file:// for a local mirror)")
    manifest_split = data.get("split", "dev")
    defaults = data.get("defaults") or {}
    scenarios = []
    seen_ids: set[str] = set()
    for entry in data["scenarios"]:
        ident = entry["id"]
        if ident in seen_ids:
            raise DatasetError(f"{path}: duplicate scenario id {ident}")
        seen_ids.add(ident)
        source_type = entry["source_type"]
        if source_type not in SOURCE_TYPES:
            raise DatasetError(f"{ident}: unknown source_type {source_type!r}")
        if source_type == "benign_lab":
            raise DatasetError(f"{ident}: benign_lab datasets belong under benign.manifests, "
                               "where the common denominator is applied")
        sha = entry["sha256"].lower()
        if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            raise DatasetError(f"{ident}: sha256 is not a 64-char hex digest")
        split = entry.get("split", manifest_split)
        if split not in SCENARIO_SPLITS:
            raise DatasetError(f"{ident}: split must be one of {SCENARIO_SPLITS}, got {split!r}")
        file_name = entry["file"]
        if "/" in file_name or "\\" in file_name or file_name in ("", ".", ".."):
            raise DatasetError(f"{ident}: file must be a plain cache file name, got {file_name!r}")
        remote = entry.get("path", file_name)
        expected = _criteria_list(entry.get("expected"), f"{ident}.expected")
        if not expected:
            raise DatasetError(f"{ident}: at least one expected criteria entry is required")
        # Manifest-level provenance (source, license, commit) is inherited by each scenario.
        meta = {k: data[k] for k in ("source", "source_url", "license", "commit") if k in data}
        meta.update({k: v for k, v in entry.items() if k not in _SCENARIO_KEYS})
        size = entry.get("size")
        scenarios.append(Scenario(
            id=ident,
            file=file_name,
            sha256=sha,
            source_type=source_type,
            technique=entry["technique"],
            url=base_url + urllib.parse.quote(remote, safe="/"),
            expected=expected,
            meta=meta,
            split=split,
            cluster=str(entry.get("cluster", "")),
            must_not_alert=_criteria_list(entry.get("must_not_alert", defaults.get("must_not_alert")),
                                          f"{ident}.must_not_alert"),
            ambiguous=_criteria_list(entry.get("ambiguous", defaults.get("ambiguous")),
                                     f"{ident}.ambiguous"),
            size=int(size) if size is not None else None,
            manifest=Path(path).as_posix(),
        ))
    return scenarios


def check_disjoint_splits(items: Iterable[tuple[str, str, str]], what: str) -> None:
    """Refuse a key (file SHA-256, cluster, host) found in more than one split.

    ``items`` are (key, split, label). A shared key means the tuning part saw data
    of the part that supports the verdict (leakage), so the verdict would be optimistic.
    """
    splits: dict[str, set[str]] = {}
    labels: dict[str, list[str]] = {}
    for key, split, label in items:
        splits.setdefault(key, set()).add(split)
        labels.setdefault(key, []).append(label)
    shared = sorted(k for k, v in splits.items() if len(v) > 1)
    if shared:
        listed = "; ".join(f"{k} ({', '.join(sorted(labels[k]))})" for k in shared[:5])
        more = f" and {len(shared) - 5} more" if len(shared) > 5 else ""
        raise DatasetError(f"{what} found in more than one split (leakage between tuning and verdict data): "
                           f"{listed}{more}")


def check_scenario_splits(scenarios: Iterable[Scenario]) -> None:
    """Dev and held-out scenarios share no file (SHA-256) and no cluster."""
    items = list(scenarios)
    check_disjoint_splits(((f"sha256 {s.sha256[:12]}", s.split, s.id) for s in items), "attack data file")
    check_disjoint_splits(((f"cluster {s.cluster}", s.split, s.id) for s in items), "attack cluster")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _default_opener(url: str, timeout: float) -> Any:
    # Defence in depth: manifests are already checked, but never open any other scheme.
    if not url.startswith(("https://", "file://")):
        raise DatasetError(f"refusing to open {url!r}: only https:// and file:// are allowed")
    request = urllib.request.Request(url, headers={"User-Agent": "rulegate-dataset-fetch"})  # noqa: S310 # scheme checked
    return urllib.request.urlopen(request, timeout=timeout)  # noqa: S310 # scheme checked above


def fetch_file(
    url: str,
    sha256: str,
    file_name: str,
    cache_dir: str | Path,
    *,
    label: str,
    size: int | None = None,
    opener: Callable[..., Any] | None = None,
    timeout: float = DEFAULT_TIMEOUT_S,
    max_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
) -> tuple[Path, str]:
    """Download ``url`` to ``cache_dir/file_name`` and keep it only if its SHA-256 matches.

    Returns (path, status) where status is "cached" or "downloaded". A file already present
    with the right digest is never downloaded again. The download stops as soon as it
    exceeds ``max_bytes`` (or the declared ``size``), and nothing is kept on any failure.
    """
    cache = Path(cache_dir)
    cache.mkdir(parents=True, exist_ok=True)
    target = cache / file_name
    if target.exists() and sha256_file(target) == sha256:
        return target, "cached"
    limit = min(max_bytes, size) if size else max_bytes

    tmp = target.with_suffix(target.suffix + ".part")
    try:
        resp_cm = opener(url) if opener is not None else _default_opener(url, timeout)
        with resp_cm as resp, tmp.open("wb") as out:
            declared = getattr(resp, "headers", None)
            length = declared.get("Content-Length") if declared is not None else None
            if length is not None and str(length).isdigit() and int(length) > limit:
                raise DatasetError(f"{label}: server announces {int(length):,} bytes, above the "
                                   f"limit of {limit:,}; nothing was saved")
            received = 0
            for chunk in iter(lambda: resp.read(1 << 20), b""):
                received += len(chunk)
                if received > limit:
                    raise DatasetError(f"{label}: download exceeded {limit:,} bytes and was "
                                       "stopped; nothing was saved")
                out.write(chunk)
        actual = sha256_file(tmp)
        if actual != sha256:
            raise DatasetIntegrityError(
                f"SHA-256 mismatch for {file_name} ({label}): "
                f"expected {sha256}, got {actual}. "
                f"The file was not saved. Source: {url}"
            )
        tmp.replace(target)
    except OSError as exc:
        raise DatasetError(f"{label}: download failed ({type(exc).__name__}: {exc}); "
                           f"source {url}") from exc
    finally:
        if tmp.exists():
            tmp.unlink()
    return target, "downloaded"


def fetch_scenario(
    scenario: Scenario,
    cache_dir: str | Path,
    opener: Callable[..., Any] | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT_S,
    max_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
) -> tuple[Path, str]:
    """Download one scenario file into the cache and verify it (see ``fetch_file``)."""
    return fetch_file(scenario.url, scenario.sha256, scenario.file, cache_dir, label=scenario.id,
                      size=scenario.size, opener=opener, timeout=timeout, max_bytes=max_bytes)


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
    for raw in stream:
        line = raw.strip()
        if line:
            yield json.loads(line)


def iter_events(path: str | Path, report: Any = None) -> Iterator[dict[str, Any]]:
    """Yield events from .jsonl, .jsonl.gz, .evtx, or every .json/.jsonl member of a zip.

    Zip members are read in memory; nothing is extracted to disk. EVTX reader problems
    are recorded in ``report`` (an ``evtxio.ReadReport``) when one is given.
    """
    path = Path(path)
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as zf:
            for name in sorted(zf.namelist()):
                if name.endswith((".json", ".jsonl")) and not name.startswith("__MACOSX"):
                    with zf.open(name) as raw:
                        yield from iter_jsonl(io.TextIOWrapper(raw, encoding="utf-8"))
    elif path.suffix.lower() == ".evtx":
        from .evtxio import iter_evtx
        yield from iter_evtx(path, report)
    elif path.suffix == ".gz":
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            yield from iter_jsonl(fh)
    else:
        with path.open(encoding="utf-8") as fh:
            yield from iter_jsonl(fh)
