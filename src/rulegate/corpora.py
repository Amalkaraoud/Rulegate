"""Public benign corpora: pinned archives, one-off preparation, and the eligible events.

A public benign corpus (for example NextronSystems evtx-baseline) ships one archive per
host. RuleGate downloads each archive (pinned SHA-256, size limit), extracts only the
Sysmon log, parses it, keeps the events of the common denominator (Sysmon channel, the
configured EventID, target image) and writes them once to ``<cache>/prepared/`` as
deterministic gzip JSON lines with a metadata file. Evaluations read only the prepared
files, which are small; the large archives can be deleted after preparation.

The category of a public corpus is declared in its manifest and is normally
``presumed_benign``: curated by a third party, not validated by the user. RuleGate never
returns PASS on presumed-benign data (docs/METHODOLOGY.md 5.4). A manifest that declares
``validated_benign`` must name its human review record (``validation``, checked against its
SHA-256): one line in a manifest is not evidence (docs/BENIGN_CORPUS_PROTOCOL.md).
"""

from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import json
import shutil
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .benign import Denominator, classify, dedup_key, load_benign_manifest, lower_keys, parse_time
from .datasets import (
    DEFAULT_MAX_DOWNLOAD_BYTES,
    DEFAULT_TIMEOUT_S,
    DatasetError,
    DatasetIntegrityError,
    check_disjoint_splits,
    fetch_file,
    sha256_file,
)
from .evtxio import ReadReport, extract_member, iter_evtx
from .safeio import load_yaml_file

CATEGORIES = ("validated_benign", "presumed_benign")
# JSON-lines corpora may also be synthetic (tests, the demo); such data never supports PASS.
JSONL_CATEGORIES = (*CATEGORIES, "synthetic")
SPLITS = ("dev", "test")
PREPARED_FORMAT = 1  # bump when normalisation or filtering changes
DEFAULT_MAX_EXTRACT_BYTES = 4 * 1024 * 1024 * 1024


@dataclass(frozen=True)
class Asset:
    id: str
    file: str
    url: str
    sha256: str
    host: str
    split: str
    member: str
    size: int | None = None


@dataclass
class PublicManifest:
    path: str
    source: str
    license: str
    category: str
    assets: list[Asset]
    meta: dict[str, Any] = field(default_factory=dict)


def check_validation(data: dict[str, Any], manifest_path: str | Path) -> dict[str, str]:
    """The human review record that a ``validated_benign`` manifest must name (since 0.4).

    ``validation`` holds ``by`` (who reviewed), ``date`` (YYYY-MM-DD), ``method`` (how) and
    ``record``, a file beside the manifest whose SHA-256 is ``record_sha256``. RuleGate checks
    that the record exists and is unchanged; it cannot check that the review was done well.
    """
    where = f"{manifest_path}: category validated_benign"
    block = data.get("validation")
    if not isinstance(block, dict):
        raise DatasetError(f"{where} needs a validation record (by, date, method, record, record_sha256); "
                           "without one, declare presumed_benign")
    for key in ("by", "date", "method", "record", "record_sha256"):
        if not str(block.get(key) or "").strip():
            raise DatasetError(f"{where}: validation.{key} is missing or empty")
    try:
        dt.date.fromisoformat(str(block["date"]))
    except ValueError:
        raise DatasetError(f"{where}: validation.date must be YYYY-MM-DD, got {block['date']!r}") from None
    folder = Path(manifest_path).resolve().parent
    record = (folder / str(block["record"])).resolve()
    if not record.is_relative_to(folder):
        raise DatasetError(f"{where}: validation.record must stay beside the manifest, got {block['record']!r}")
    if not record.is_file():
        raise DatasetError(f"{where}: validation record {block['record']} not found")
    actual = sha256_file(record)
    if actual != str(block["record_sha256"]).lower():
        raise DatasetIntegrityError(f"{where}: validation record {block['record']} does not match its "
                                    f"SHA-256 (expected {block['record_sha256']}, got {actual})")
    return {key: str(block[key]) for key in ("by", "date", "method", "record")} | {"record_sha256": actual}


def load_public_manifest(path: str | Path) -> PublicManifest:
    data = load_yaml_file(path)
    if not isinstance(data, dict) or not data.get("assets"):
        raise DatasetError(f"{path}: a public benign manifest needs assets")
    category = data.get("category")
    if category not in CATEGORIES:
        raise DatasetError(f"{path}: category must be one of {CATEGORIES}, got {category!r}")
    if category == "validated_benign":
        check_validation(data, path)
    base_url = str(data.get("base_url", ""))
    if not base_url.startswith(("https://", "file://")):
        raise DatasetError(f"{path}: base_url must use https (or file:// for a local mirror)")
    base_url = base_url.rstrip("/") + "/"
    default_member = data.get("member")
    assets, ids = [], set()
    for entry in data["assets"]:
        ident = entry["id"]
        if ident in ids:
            raise DatasetError(f"{path}: duplicate asset id {ident}")
        ids.add(ident)
        sha = str(entry["sha256"]).lower()
        if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            raise DatasetError(f"{ident}: sha256 is not a 64-char hex digest")
        if entry.get("split") not in SPLITS:
            raise DatasetError(f"{ident}: split must be one of {SPLITS}")
        member = entry.get("member", default_member)
        if not member:
            raise DatasetError(f"{ident}: no member (the log file inside the archive) declared")
        file_name = entry["file"]
        if "/" in file_name or "\\" in file_name:
            raise DatasetError(f"{ident}: file must be a plain file name")
        assets.append(Asset(ident, file_name, base_url + file_name, sha, str(entry.get("host", ident)),
                            entry["split"], member, int(entry["size"]) if "size" in entry else None))
    meta = {k: data[k] for k in ("source", "source_url", "license", "release", "commit", "notes", "validation")
            if k in data}
    return PublicManifest(Path(path).as_posix(), str(data.get("source", "")), str(data.get("license", "")),
                          category, assets, meta)


def _filter_spec(denom: Denominator) -> dict[str, Any]:
    return {"event_id": denom.event_id, "channel": denom.channel,
            "target_image_endswith": denom.target_image_endswith}


def prepared_paths(asset: Asset, cache_dir: str | Path) -> tuple[Path, Path]:
    base = Path(cache_dir) / "prepared"
    return base / f"{asset.id}.jsonl.gz", base / f"{asset.id}.meta.json"


def fetch_asset(asset: Asset, cache_dir: str | Path, *, timeout: float = DEFAULT_TIMEOUT_S,
                max_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES, opener: Any = None) -> tuple[Path, str]:
    return fetch_file(asset.url, asset.sha256, asset.file, Path(cache_dir) / "archives", label=asset.id,
                      size=asset.size, opener=opener, timeout=timeout, max_bytes=max_bytes)


def _span(times: list[dt.datetime]) -> dict[str, Any]:
    if not times:
        return {"first": None, "last": None, "hours": 0.0}
    first, last = min(times), max(times)
    return {"first": first.strftime("%Y-%m-%dT%H:%M:%SZ"), "last": last.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "hours": round((last - first).total_seconds() / 3600, 3)}


def prepare_asset(asset: Asset, cache_dir: str | Path, denom: Denominator, *,
                  max_extract_bytes: int = DEFAULT_MAX_EXTRACT_BYTES) -> dict[str, Any]:
    """Build the prepared eligible-event file for one downloaded archive. Returns its metadata."""
    archive = Path(cache_dir) / "archives" / asset.file
    if not archive.exists():
        raise DatasetError(f"{asset.id}: archive not downloaded; run `rulegate datasets fetch`")
    if sha256_file(archive) != asset.sha256:
        raise DatasetIntegrityError(f"{asset.id}: archive does not match its pinned SHA-256; delete it "
                                    "and fetch again")
    out_path, meta_path = prepared_paths(asset, cache_dir)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    work = Path(cache_dir) / "tmp" / asset.id
    if work.exists():
        shutil.rmtree(work)
    report = ReadReport(asset.member)
    exclusions: Counter[str] = Counter()
    hosts: Counter[str] = Counter()
    times: list[dt.datetime] = []  # first and last record time of the whole log
    first_seen: str | None = None
    last_seen: str | None = None
    seen: set[tuple[str, int]] = set()
    tmp_out = out_path.with_suffix(".part")
    try:
        evtx_path = extract_member(archive, asset.member, work, max_extract_bytes)
        with tmp_out.open("wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz:
            for event in iter_evtx(evtx_path, report):
                created = event.get("TimeCreated")
                if isinstance(created, str):
                    if first_seen is None or created < first_seen:
                        first_seen = created
                    if last_seen is None or created > last_seen:
                        last_seen = created
                reason = classify(event, denom)
                if reason is None:
                    key = dedup_key(event)
                    if key in seen:
                        reason = "duplicate"
                    else:
                        seen.add(key)
                if reason is not None:
                    exclusions[reason] += 1
                    continue
                hosts[str(lower_keys(event).get("computer"))] += 1
                gz.write((json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))
        tmp_out.replace(out_path)
        times = [t for t in (parse_time(first_seen), parse_time(last_seen)) if t is not None]
    finally:
        if tmp_out.exists():
            tmp_out.unlink()
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(work.parent, ignore_errors=True) if work.parent.exists() and not any(
            work.parent.iterdir()) else None
    meta = {
        "format": PREPARED_FORMAT,
        "asset": asset.id,
        "archive_sha256": asset.sha256,
        "member": asset.member,
        "filter": _filter_spec(denom),
        "read": report.as_dict(),
        "eligible": sum(hosts.values()),
        "exclusions": dict(sorted(exclusions.items())),
        "hosts": dict(sorted(hosts.items())),
        "span": _span(times),  # whole log, not only eligible events: the observation time
        "sha256": sha256_file(out_path),
    }
    meta_path.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return meta


def read_prepared(asset: Asset, cache_dir: str | Path, denom: Denominator) -> tuple[dict[str, Any], Path]:
    """Return (metadata, path) of a prepared asset after checking it matches the pin and filter."""
    out_path, meta_path = prepared_paths(asset, cache_dir)
    if not out_path.exists() or not meta_path.exists():
        raise DatasetError(f"{asset.id}: not prepared; run `rulegate datasets fetch` then "
                           "`rulegate datasets prepare`")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    stale = []
    if meta.get("format") != PREPARED_FORMAT:
        stale.append("preparation format changed")
    if meta.get("archive_sha256") != asset.sha256:
        stale.append("archive pin changed")
    if meta.get("filter") != _filter_spec(denom):
        stale.append("denominator definition changed")
    if stale:
        raise DatasetError(f"{asset.id}: prepared file is stale ({', '.join(stale)}); run "
                           "`rulegate datasets prepare` again")
    if sha256_file(out_path) != meta.get("sha256"):
        raise DatasetIntegrityError(f"{asset.id}: prepared file was modified after preparation; "
                                    "run `rulegate datasets prepare` again")
    return meta, out_path


def iter_prepared(path: Path) -> Iterable[dict[str, Any]]:
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                yield json.loads(line)


@dataclass
class BenignCorpus:
    """Eligible events of one benign corpus (one manifest, one split), ready for measurement."""

    name: str
    category: str
    split: str
    source: str
    license: str
    events: list[dict[str, Any]] = field(default_factory=list)
    hosts: dict[str, dict[str, Any]] = field(default_factory=dict)  # host -> {events, hours}
    quality: list[str] = field(default_factory=list)
    assets: list[dict[str, Any]] = field(default_factory=list)
    fingerprint: str = ""

    @property
    def n(self) -> int:
        return len(self.events)

    def summary(self) -> dict[str, Any]:
        return {"name": self.name, "category": self.category, "split": self.split, "source": self.source,
                "license": self.license, "eligible": self.n, "hosts": self.hosts,
                "quality": self.quality, "assets": self.assets, "fingerprint": self.fingerprint}


def short_host(name: Any) -> str:
    """Host identity for grouping: lower case, without the DNS domain (FQDN and NetBIOS
    spellings of one machine, e.g. WIN-X and WIN-X.corp.example, are the same host)."""
    text = str(name or "?").strip().lower()
    return text.split(".", 1)[0] or "?"


def check_benign_splits(cfg: dict[str, Any]) -> None:
    """Benign dev and test parts share no file (SHA-256) and no declared host.

    The protocol splits by host (BENIGN_PROTOCOL.md section 3): a host in both parts
    lets tuning see the machines that support the FP verdict. Checks every benign
    manifest kind together (public, JSON lines, lab) from the manifests alone.
    """
    benign_cfg = cfg.get("benign") or {}
    items: list[tuple[str, str, str, str]] = []  # (sha256, host, split, label)
    for m in benign_cfg.get("public_manifests") or []:
        items += [(a.sha256, a.host, a.split, a.id) for a in load_public_manifest(m).assets]
    for m in benign_cfg.get("jsonl_manifests") or []:
        data = load_yaml_file(m)
        files = data.get("files") if isinstance(data, dict) else None
        if not isinstance(files, list):
            raise DatasetError(f"{m}: a JSON-lines benign manifest needs files")
        items += [(str(f.get("sha256", "")).lower(), str(f.get("host", "")), str(f.get("split")),
                   str(f.get("file"))) for f in files if isinstance(f, dict)]
    for m in benign_cfg.get("manifests") or []:
        items += [(d.sha256, d.host, d.split, d.id) for d in load_benign_manifest(m)]
    check_disjoint_splits(((f"sha256 {sha[:12]}", split, label) for sha, _, split, label in items if sha),
                          "benign data file")
    check_disjoint_splits(((f"host {short_host(host)}", split, label) for _, host, split, label in items
                           if host.strip()), "benign host")


def host_key(event: dict[str, Any]) -> str:
    return short_host(lower_keys(event).get("computer"))


def load_public_corpus(manifest: PublicManifest, cache_dir: str | Path, denom: Denominator,
                       split: str = "test") -> BenignCorpus:
    """Load the prepared eligible events of one split. Dev assets are never opened for test."""
    if split not in SPLITS:
        raise ValueError(f"split must be one of {SPLITS}")
    corpus = BenignCorpus(Path(manifest.path).stem, manifest.category, split, manifest.source,
                          manifest.license)
    digest = hashlib.sha256()
    seen: set[tuple[str, int]] = set()
    for asset in manifest.assets:
        if asset.split != split:
            continue
        meta, path = read_prepared(asset, cache_dir, denom)
        digest.update(f"{asset.id}:{meta['sha256']}\n".encode())
        read = meta["read"]
        if read.get("truncated") or read.get("parse_errors"):
            corpus.quality.append(
                f"{asset.id}: reader stopped early or skipped records after {read['records']:,} records "
                f"({read['parse_errors']} unparsable; {'; '.join(read['reader_errors'][:1])})")
        duplicates_across = 0
        for event in iter_prepared(path):
            key = dedup_key(event)
            if key in seen:
                duplicates_across += 1
                continue
            seen.add(key)
            corpus.events.append(event)
        if duplicates_across:
            corpus.quality.append(f"{asset.id}: {duplicates_across} events duplicated across assets were "
                                  "dropped")
        # One archive is one host's log: its observation time is the log's time span.
        entry = corpus.hosts.setdefault(short_host(asset.host), {"events": 0, "hours": 0.0})
        entry["events"] += sum(meta["hosts"].values())
        entry["hours"] = round(entry["hours"] + float(meta["span"]["hours"]), 3)
        other = {short_host(h) for h in meta["hosts"]} - {short_host(asset.host)}
        if other:
            corpus.quality.append(f"{asset.id}: events name other computer(s) {sorted(other)} than the "
                                  f"declared host {asset.host}")
        corpus.assets.append({"id": asset.id, "host": asset.host, "archive_sha256": asset.sha256,
                              "prepared_sha256": meta["sha256"], "eligible": meta["eligible"],
                              "records_read": read["records"], "span": meta["span"]})
    if not corpus.assets:
        corpus.quality.append(f"no {split} asset in {manifest.path}")
    corpus.fingerprint = digest.hexdigest()
    return corpus


# --- benign JSON-lines corpora (user exports, demo data) --------------------------------

def load_jsonl_corpus(manifest_path: str | Path, denom: Denominator, split: str = "test") -> BenignCorpus:
    """A benign corpus made of JSON-lines exports listed in a small manifest.

    Manifest keys: ``name``, ``category`` (validated_benign, presumed_benign or synthetic), ``source``,
    ``license``, ``files`` (each: ``file`` relative to the manifest, ``sha256``, ``host``,
    ``hours`` observed, ``split`` dev or test). Events go through the same denominator and
    de-duplication as every other corpus.
    """
    path = Path(manifest_path)
    data = load_yaml_file(path)
    if not isinstance(data, dict) or not data.get("files"):
        raise DatasetError(f"{path}: a JSON-lines benign manifest needs files")
    category = data.get("category")
    if category not in JSONL_CATEGORIES:
        raise DatasetError(f"{path}: category must be one of {JSONL_CATEGORIES}, got {category!r}")
    if category == "validated_benign":
        check_validation(data, path)
    corpus = BenignCorpus(str(data.get("name") or path.stem), category, split, str(data.get("source", "")),
                          str(data.get("license", "")))
    digest = hashlib.sha256()
    seen: set[tuple[str, int]] = set()
    from .datasets import iter_events
    for entry in data["files"]:
        if entry.get("split") not in SPLITS:
            raise DatasetError(f"{path}: {entry.get('file')}: split must be one of {SPLITS}")
        if entry["split"] != split:
            continue
        file_path = path.parent / entry["file"]
        if not file_path.is_file():
            raise DatasetError(f"{path}: {file_path} not found")
        actual = sha256_file(file_path)
        if actual != str(entry["sha256"]).lower():
            raise DatasetIntegrityError(f"{file_path}: SHA-256 mismatch, expected {entry['sha256']}, got {actual}")
        digest.update(f"{entry['file']}:{actual}\n".encode())
        host = short_host(entry.get("host", file_path.stem))
        hentry = corpus.hosts.setdefault(host, {"events": 0, "hours": 0.0})
        hentry["hours"] = round(hentry["hours"] + float(entry.get("hours", 0.0)), 3)
        excluded: Counter[str] = Counter()
        for event in iter_events(file_path):
            reason = classify(event, denom)
            if reason is None:
                key = dedup_key(event)
                if key in seen:
                    reason = "duplicate"
                else:
                    seen.add(key)
            if reason is not None:
                excluded[reason] += 1
                continue
            corpus.events.append(event)
            hentry["events"] += 1
        if excluded.get("invalid_base_fields"):
            corpus.quality.append(f"{entry['file']}: {excluded['invalid_base_fields']} events with invalid base "
                                  "fields excluded")
        corpus.assets.append({"id": entry["file"], "host": host, "sha256": actual,
                              "eligible": hentry["events"], "excluded": dict(excluded)})
    if not corpus.assets:
        corpus.quality.append(f"no {split} file in {path}")
    corpus.fingerprint = digest.hexdigest()
    return corpus
