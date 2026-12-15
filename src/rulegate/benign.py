"""Benign corpus: the common FP denominator, corpus validity and FP measurement.

See docs/BENIGN_PROTOCOL.md, section 4. N is computed once per test corpus and
is the same for every rule. Rule-specific conditions and filters only change the
numerator A (matches inside N).
"""

from __future__ import annotations

import datetime as dt
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .datasets import DatasetError, DatasetIntegrityError, check_disjoint_splits, iter_events, sha256_file
from .safeio import load_yaml_file

SPLITS = ("dev", "test")
GRANTED_ACCESS_RE = re.compile(r"^0x[0-9a-fA-F]+$")
_TIME_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.(\d+))?\s*(Z|[+-]\d{2}:?\d{2})?$"
)

# Exclusion steps, in the order they are applied (protocol 4.1 / 4.3).
EXCLUSION_STEPS = (
    "dev_split",
    "discarded_session",
    "other_event_id",
    "other_channel",
    "non_lsass_target",
    "invalid_base_fields",
    "outside_window",
    "duplicate",
)
# Events removed at these steps cannot match a process_access rule (the pipeline adds
# EventID and Channel conditions), so they are not kept for "alerts outside N".
_NOT_KEPT = {"other_event_id", "other_channel"}


@dataclass(frozen=True)
class Denominator:
    event_id: int = 10
    channel: str = "Microsoft-Windows-Sysmon/Operational"
    target_image_endswith: str = "\\lsass.exe"

    @classmethod
    def from_config(cls, cfg: dict[str, Any]) -> Denominator:
        return cls(**((cfg.get("benign") or {}).get("denominator") or {}))


@dataclass(frozen=True)
class Validity:
    max_invalid_share: float = 0.01
    max_host_share: float = 0.5
    min_collection_days: float = 7
    positive_control_processes: tuple[str, ...] = ("\\MsMpEng.exe", "\\svchost.exe", "\\taskmgr.exe")

    @classmethod
    def from_config(cls, cfg: dict[str, Any]) -> Validity:
        raw = dict((cfg.get("benign") or {}).get("validity") or {})
        if "positive_control_processes" in raw:
            raw["positive_control_processes"] = tuple(raw["positive_control_processes"])
        return cls(**raw)


# --- event helpers -------------------------------------------------------------

def lower_keys(event: dict[str, Any]) -> dict[str, Any]:
    """Lower-case field names; for case-only duplicates keep the first non-null value."""
    out: dict[str, Any] = {}
    for key, value in event.items():
        k = key.lower()
        if out.get(k) is None:
            out[k] = value
    return out


def as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip()
        try:
            return int(s) if str(int(s)) == s else None
        except ValueError:
            return None
    return None


def parse_time(value: Any) -> dt.datetime | None:
    """Parse Sysmon UtcTime, ISO 8601 (Z, 7-digit fractions) or a YAML datetime; UTC."""
    if isinstance(value, dt.datetime):
        return value.replace(tzinfo=dt.UTC) if value.tzinfo is None else value.astimezone(dt.UTC)
    if not isinstance(value, str):
        return None
    m = _TIME_RE.match(value.strip())
    if not m:
        return None
    date, clock, frac, tz = m.groups()
    micro = int((frac or "0")[:6].ljust(6, "0"))
    t = dt.datetime.fromisoformat(f"{date}T{clock}").replace(microsecond=micro)
    if tz in (None, "Z"):
        return t.replace(tzinfo=dt.UTC)
    sign = 1 if tz[0] == "+" else -1
    hours, minutes = int(tz[1:3]), int(tz[-2:])
    offset = dt.timezone(sign * dt.timedelta(hours=hours, minutes=minutes))
    return t.replace(tzinfo=offset).astimezone(dt.UTC)


def event_time(event: dict[str, Any]) -> dt.datetime | None:
    ev = lower_keys(event)
    for name in ("utctime", "timecreated", "@timestamp"):
        t = parse_time(ev.get(name))
        if t is not None:
            return t
    return None


def _valid_base(ev: dict[str, Any]) -> bool:
    for name in ("sourceimage", "targetimage", "computer"):
        v = ev.get(name)
        if not isinstance(v, str) or not v.strip():
            return False
    access = ev.get("grantedaccess")
    if not isinstance(access, str) or not GRANTED_ACCESS_RE.match(access.strip()):
        return False
    return as_int(ev.get("eventrecordid")) is not None


def classify(event: dict[str, Any], denom: Denominator) -> str | None:
    """Return the exclusion reason for the event-level criteria, or None if eligible.

    Window and duplicates depend on the dataset and on other events; the caller
    applies them afterwards.
    """
    ev = lower_keys(event)
    if as_int(ev.get("eventid")) != denom.event_id:
        return "other_event_id"
    if str(ev.get("channel") or "").strip().lower() != denom.channel.lower():
        return "other_channel"
    if not str(ev.get("targetimage") or "").strip().lower().endswith(denom.target_image_endswith.lower()):
        return "non_lsass_target"
    if not _valid_base(ev):
        return "invalid_base_fields"
    return None


def dedup_key(event: dict[str, Any]) -> tuple[str, int]:
    ev = lower_keys(event)
    record_id = as_int(ev["eventrecordid"])
    if record_id is None:  # callers dedup valid events only; keep the key total anyway
        record_id = -1
    return str(ev["computer"]).strip().lower(), record_id


def has_positive_control(events: Iterable[dict[str, Any]], processes: Iterable[str]) -> bool:
    suffixes = tuple(p.lower() for p in processes)
    return any(str(lower_keys(e).get("sourceimage") or "").lower().endswith(suffixes) for e in events)


# --- manifest ------------------------------------------------------------------

@dataclass
class BenignDataset:
    id: str
    path: Path
    sha256: str
    split: str
    host: str
    window: tuple[dt.datetime, dt.datetime] | None
    discarded: bool = False

    def verified_path(self) -> Path:
        if not self.path.exists():
            raise DatasetError(f"benign dataset {self.id}: {self.path} not found")
        actual = sha256_file(self.path)
        if actual != self.sha256:
            raise DatasetIntegrityError(
                f"benign dataset {self.id}: SHA-256 mismatch, expected {self.sha256}, got {actual}"
            )
        return self.path


def load_benign_manifest(path: str | Path) -> list[BenignDataset]:
    data = load_yaml_file(path)
    if not isinstance(data, dict) or not isinstance(data.get("datasets"), list):
        raise DatasetError(f"{path}: a benign manifest needs a datasets list")
    data_dir = Path(data.get("data_dir", "data/benign"))
    out = []
    for entry in data["datasets"]:
        ident = entry["id"]
        if entry.get("source_type") != "benign_lab":
            raise DatasetError(f"{ident}: benign manifests only hold source_type benign_lab")
        if entry.get("split") not in SPLITS:
            raise DatasetError(f"{ident}: split must be one of {SPLITS}")
        sha = str(entry["sha256"]).lower()
        if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            raise DatasetError(f"{ident}: sha256 is not a 64-char hex digest")
        window = None
        if entry.get("window"):
            start, end = parse_time(entry["window"]["start"]), parse_time(entry["window"]["end"])
            if start is None or end is None or end <= start:
                raise DatasetError(f"{ident}: window needs a valid start < end (UTC)")
            window = (start, end)
        out.append(BenignDataset(ident, data_dir / entry["file"], sha, entry["split"],
                                 str(entry.get("host", "")), window, bool(entry.get("discarded", False))))
    return out


# --- corpus --------------------------------------------------------------------

@dataclass
class Corpus:
    datasets: list[BenignDataset]
    eligible: list[dict[str, Any]] = field(default_factory=list)
    excluded_in_scope: list[dict[str, Any]] = field(default_factory=list)
    exclusions: Counter[str] = field(default_factory=lambda: Counter({s: 0 for s in EXCLUSION_STEPS}))
    lsass_candidates: int = 0
    invalid_reasons: list[str] = field(default_factory=list)

    @property
    def n(self) -> int:
        return len(self.eligible)

    @property
    def valid(self) -> bool:
        return not self.invalid_reasons

    def host_shares(self) -> list[tuple[str, int, float]]:
        counts = Counter(str(lower_keys(e)["computer"]).strip().lower() for e in self.eligible)
        return [(h, c, c / self.n) for h, c in counts.most_common()]

    def summary(self) -> dict[str, Any]:
        return {
            "present": True,
            "n": self.n,
            "valid": self.valid,
            "invalid_reasons": list(self.invalid_reasons),
            "exclusions": dict(self.exclusions),
            "lsass_candidates": self.lsass_candidates,
            "host_shares": [{"host": h, "count": c, "share": s} for h, c, s in self.host_shares()[:5]],
            "datasets": [{"id": d.id, "split": d.split, "host": d.host, "discarded": d.discarded}
                         for d in self.datasets],
        }


class SplitError(DatasetError):
    """A dataset of the wrong split was given (e.g. a test entry to the dev ablation)."""


def build_corpus(datasets: list[BenignDataset], cfg: dict[str, Any], split: str = "test") -> Corpus:
    """Apply the common-denominator definition (protocol 4.1) to one split.

    split="test" (the FP verdict): dev datasets are counted as excluded.
    split="dev" (ablations, protocol 7.1): any test dataset is refused before a
    single file is opened, so the sealed test part is never read.
    """
    if split not in SPLITS:
        raise ValueError(f"split must be one of {SPLITS}")
    if split == "dev":
        sealed = [d.id for d in datasets if d.split != "dev"]
        if sealed:
            raise SplitError("dev-only operation refused test dataset(s): " + ", ".join(sealed)
                             + " (the test part stays sealed until the single test run)")
    denom, val = Denominator.from_config(cfg), Validity.from_config(cfg)
    corpus = Corpus(datasets)
    seen: set[tuple[str, int]] = set()
    windows = []
    test_sets = 0

    for ds in datasets:
        path = ds.verified_path()
        if ds.split != split:
            corpus.exclusions["dev_split"] += sum(1 for _ in iter_events(path))
            continue
        if ds.discarded:
            corpus.exclusions["discarded_session"] += sum(1 for _ in iter_events(path))
            continue
        test_sets += 1
        if ds.window is None:
            corpus.invalid_reasons.append(f"collection window not declared for {ds.id}")
        else:
            windows.append(ds.window)
        for event in iter_events(path):
            reason = classify(event, denom)
            if reason not in ("other_event_id", "other_channel", "non_lsass_target"):
                corpus.lsass_candidates += 1
            if reason is None and ds.window is not None:
                t = event_time(event)
                if t is None or not (ds.window[0] <= t < ds.window[1]):
                    reason = "outside_window"
            if reason is None:
                key = dedup_key(event)
                if key in seen:
                    reason = "duplicate"
                else:
                    seen.add(key)
            if reason is None:
                corpus.eligible.append(event)
            else:
                corpus.exclusions[reason] += 1
                if reason not in _NOT_KEPT:
                    corpus.excluded_in_scope.append(event)

    # Validity checks (protocol 6.2).
    reasons = corpus.invalid_reasons
    if test_sets == 0:
        reasons.append(f"no {split} dataset")
    if corpus.lsass_candidates:
        share = corpus.exclusions["invalid_base_fields"] / corpus.lsass_candidates
        if share > val.max_invalid_share:
            reasons.append(f"{share:.1%} of EID {denom.event_id} LSASS events have invalid base fields "
                           f"(> {val.max_invalid_share:.0%})")
    if not has_positive_control(corpus.eligible, val.positive_control_processes):
        reasons.append("positive control absent: no eligible access by "
                       + ", ".join(val.positive_control_processes))
    if corpus.n:
        host, _, share = corpus.host_shares()[0]
        if share > val.max_host_share:
            reasons.append(f"host {host} provides {share:.1%} of the {split} denominator (> {val.max_host_share:.0%})")
    if windows:
        span = (max(w[1] for w in windows) - min(w[0] for w in windows)).total_seconds() / 86_400
        if span < val.min_collection_days:
            reasons.append(f"collection spans {span:.1f} days (< {val.min_collection_days:g})")
    return corpus


def load_corpus(cfg: dict[str, Any]) -> Corpus | None:
    """Build the benign test corpus, or return None when no benign manifest is configured."""
    manifests = (cfg.get("benign") or {}).get("manifests") or []
    if not manifests:
        return None
    datasets = [d for m in manifests for d in load_benign_manifest(m)]
    check_disjoint_splits(((f"sha256 {d.sha256[:12]}", d.split, d.id) for d in datasets), "benign data file")
    check_disjoint_splits(((f"host {d.host.strip().lower().split('.', 1)[0]}", d.split, d.id) for d in datasets
                           if d.host.strip()), "benign host")
    return build_corpus(datasets, cfg)
