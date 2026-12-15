"""Single test run (protocol 7.3) and its append-only log.

A test run evaluates the frozen rules on the sealed test part once. The log is a
JSON-lines file; every record carries the SHA-256 of the previous line, so an
edited or removed record breaks the chain.

Records of one run share a ``run_id``:

* ``started``   written and flushed to disk *before* any measurement: rule commit
                and file hashes, corpus and configuration fingerprints.
* ``completed`` written after the measurement, before any result is shown:
                eligible events N, per-rule results, exit code. Only a run with
                this record has a **final** verdict.
* ``aborted``   written when the run fails with an exception or Ctrl+C.

A run with ``started`` and nothing else was killed (power loss, process killed):
its status is **interrupted**. Aborted and interrupted runs carry no verdict.

Sealing rules, checked before ``started`` is written:

* the rule files must be committed and unchanged in Git (frozen rule, 7.2);
* a corpus with a final run is spent: no second test run on it;
* after an aborted or interrupted run, a retry on the same corpus is allowed only
  with the same rule files, configuration and RuleGate version, and records
  ``retry_of``; the log must then be tracked in Git with that run's ``started``
  record committed (see below).

Anchoring. A hash chain detects an edited record but not removed *last*
records: dropping a ``completed`` record turns a final run into an interrupted
one, which could then be retried. A file cannot prove its own tail, so the log
is anchored to Git: when the log is tracked, the version committed at HEAD must
be a prefix of the file (committed records can never be removed or changed),
and a retry needs the interrupted ``started`` record to be committed, which
leaves a visible commit. Commit the log after every run.

Concurrency. A run holds ``<log>.lock`` (created exclusively) from the seal
check to its last record, so two runs cannot both pass the seal on one corpus.
A lock left by a killed process is never removed automatically.

The log holds no absolute local path and no event content: rule paths are relative
to the Git repository, datasets are named by id and SHA-256.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import json
import os
import subprocess
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from . import __version__
from .benign import BenignDataset, Denominator, Validity, load_benign_manifest
from .datasets import load_manifest, sha256_file
from .evaluate import evaluate

GENESIS = "0" * 64
FINAL, ABORTED, INTERRUPTED = "final", "aborted (no verdict)", "interrupted (no verdict)"


class TestRunError(Exception):
    """The test run is refused; nothing was written to the log."""

    __test__ = False  # not a pytest class


class TestRunLogError(TestRunError):
    """The log is unreadable or its hash chain is broken."""


# --- fingerprints ------------------------------------------------------------------

def _canonical_sha256(obj: Any) -> str:
    text = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def config_fingerprint(cfg: dict[str, Any]) -> str:
    """SHA-256 of the settings that decide a verdict, with defaults applied.

    File paths are left out: they differ between machines and do not change a
    result. Rule and corpus identity are recorded separately by content hash.
    """
    return _canonical_sha256({
        "thresholds": cfg["thresholds"],
        "denominator": dataclasses.asdict(Denominator.from_config(cfg)),
        "validity": dataclasses.asdict(Validity.from_config(cfg)),
    })


def sealed_test_datasets(cfg: dict[str, Any]) -> list[BenignDataset]:
    """Test-split benign datasets, each checked against its manifest SHA-256."""
    manifests = (cfg.get("benign") or {}).get("manifests") or []
    datasets = [d for m in manifests for d in load_benign_manifest(m) if d.split == "test"]
    for d in datasets:
        d.verified_path()
    return datasets


def corpus_fingerprint(datasets: list[BenignDataset]) -> str:
    """SHA-256 over the test datasets: id, file hash, window and discarded flag."""
    return _canonical_sha256(sorted(
        ({"id": d.id, "sha256": d.sha256, "discarded": d.discarded,
          "window": [t.isoformat() for t in d.window] if d.window else None} for d in datasets),
        key=lambda x: x["id"]))


# --- Git provenance ------------------------------------------------------------------

def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True,
                          encoding="utf-8", check=False)
    if proc.returncode != 0:
        raise TestRunError(f"git {' '.join(args)} failed: {proc.stderr.strip() or proc.returncode}")
    return proc.stdout.strip()


def rule_files(cfg: dict[str, Any]) -> list[tuple[Path, str]]:
    files = [(p, "gating") for p in sorted(Path(cfg["rules"]["gating"]).glob("*.yml"))]
    return files + [(p, "reference") for p in sorted(Path(cfg["rules"]["reference"]).glob("*.yml"))]


def rule_provenance(cfg: dict[str, Any]) -> tuple[str, list[dict[str, str]]]:
    """(HEAD commit, per-rule records). Refuses rules that are not committed as-is."""
    files = rule_files(cfg)
    if not any(role == "gating" for _, role in files):
        raise TestRunError("no gating rule to evaluate")
    first = files[0][0].resolve().parent
    top = Path(_git(first, "rev-parse", "--show-toplevel")).resolve()
    head = _git(top, "rev-parse", "HEAD")
    rules = []
    for given, role in files:
        path = given.resolve()
        if not path.is_relative_to(top):
            raise TestRunError(f"{path.name} is outside the Git repository of the rules")
        rel = path.relative_to(top).as_posix()
        if _git(top, "status", "--porcelain", "--", rel):
            raise TestRunError(f"{rel} is not committed as-is: freeze the rule in a commit first (protocol 7.2)")
        last = _git(top, "log", "-1", "--format=%H", "--", rel)
        if not last:
            raise TestRunError(f"{rel} has no commit")
        rules.append({"file": rel, "role": role, "sha256": sha256_file(path), "last_commit": last})
    return head, rules


# --- log -------------------------------------------------------------------------------

def read_log(log_path: str | Path) -> list[dict[str, Any]]:
    """All records, after checking every line parses and the hash chain holds."""
    path = Path(log_path)
    if not path.exists():
        return []
    raw = path.read_bytes()
    if raw and not raw.endswith(b"\n"):
        raise TestRunLogError(f"{path.name} ends with a partial record; inspect it before any new run")
    records, prev = [], GENESIS
    for number, line in enumerate(raw.splitlines(), 1):
        try:
            record = json.loads(line)
        except ValueError as exc:
            raise TestRunLogError(f"{path.name} line {number} is not valid JSON") from exc
        if record.get("prev") != prev:
            raise TestRunLogError(f"{path.name} line {number}: hash chain broken (a record was edited or removed)")
        records.append(record)
        prev = hashlib.sha256(line).hexdigest()
    return records


def _append(log_path: Path, record: dict[str, Any]) -> None:
    """Append one record and force it to disk before returning."""
    records_prev = GENESIS
    if log_path.exists():
        read_log(log_path)  # refuse to extend a broken log
        lines = log_path.read_bytes().splitlines()
        if lines:
            records_prev = hashlib.sha256(lines[-1]).hexdigest()
    line = json.dumps({**record, "prev": records_prev}, sort_keys=True, ensure_ascii=False) + "\n"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())


def log_anchor(log_path: str | Path) -> tuple[str, bytes]:
    """("tracked", committed bytes) when the log is tracked in Git at HEAD, else
    ("untracked", b"") or ("outside Git", b""). Raises TestRunLogError when the
    committed version is not a prefix of the file (committed records removed or
    changed)."""
    path = Path(log_path).resolve()
    folder = path.parent
    while not folder.exists():
        folder = folder.parent
    top = subprocess.run(["git", "-C", str(folder), "rev-parse", "--show-toplevel"],
                         capture_output=True, text=True, encoding="utf-8", check=False)
    if top.returncode != 0:
        return "outside Git", b""
    root = Path(top.stdout.strip()).resolve()
    rel = path.relative_to(root).as_posix()
    if subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", "-q", "HEAD"],
                      capture_output=True, check=False).returncode != 0:
        return "untracked", b""  # repository without a commit yet
    listed = subprocess.run(["git", "-C", str(root), "ls-tree", "--name-only", "HEAD", "--", rel],
                            capture_output=True, text=True, encoding="utf-8", check=False)
    if listed.returncode == 0 and not listed.stdout.strip():
        return "untracked", b""
    shown = subprocess.run(["git", "-C", str(root), "show", f"HEAD:{rel}"], capture_output=True, check=False)
    if listed.returncode != 0 or shown.returncode != 0:
        raise TestRunLogError(f"cannot read {path.name} from Git HEAD")
    current = path.read_bytes() if path.exists() else b""
    # Git may check the file out with CRLF (core.autocrlf on Windows): compare by lines.
    if not current.replace(b"\r\n", b"\n").startswith(shown.stdout.replace(b"\r\n", b"\n")):
        raise TestRunLogError(f"{path.name}: records committed at HEAD were removed or changed; "
                              "restore the committed log before any new run")
    return "tracked", shown.stdout


@contextmanager
def run_lock(log_path: Path) -> Iterator[None]:
    """Exclusive lock beside the log for the whole run (seal check to last record)."""
    lock = log_path.with_name(log_path.name + ".lock")
    lock.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    except FileExistsError:
        raise TestRunError(f"another test run holds {lock.name}; if no run is active (killed process), "
                           "check the log with `rulegate test-log`, then delete the lock file") from None
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(f"pid {os.getpid()} at {_now()}\n")
        yield
    finally:
        lock.unlink(missing_ok=True)


def runs(log_path: str | Path) -> list[dict[str, Any]]:
    """One entry per run_id, in start order, with its status."""
    by_id: dict[str, dict[str, Any]] = {}
    for record in read_log(log_path):
        rid, kind = record.get("run_id"), record.get("record")
        if not isinstance(rid, str) or not rid:
            raise TestRunLogError(f"record {kind!r} has no run_id")
        if kind == "started":
            if rid in by_id:
                raise TestRunLogError(f"run {rid} started twice")
            by_id[rid] = {"run_id": rid, "status": INTERRUPTED, "started": record}
            continue
        run = by_id.get(rid)
        if run is None or run["status"] != INTERRUPTED:
            raise TestRunLogError(f"record {kind!r} for run {rid} without an open start")
        if kind == "completed":
            run.update(status=FINAL, completed=record)
        elif kind == "aborted":
            run.update(status=ABORTED, aborted=record)
        else:
            raise TestRunLogError(f"unknown record type {kind!r}")
    return list(by_id.values())


def _now() -> str:
    return dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _check_seal(previous: list[dict[str, Any]], start: dict[str, Any]) -> list[str]:
    """Return the ids this run retries, or raise if the test corpus is spent."""
    retry_of = []
    for run in previous:
        s = run["started"]
        if s["corpus_sha256"] != start["corpus_sha256"]:
            continue
        if run["status"] == FINAL:
            raise TestRunError(f"test corpus {start['corpus_sha256'][:12]} is spent: run {run['run_id']} "
                               "already gave a final verdict; a new verdict needs a fresh test collection")
        same = (s["rules"] == start["rules"] and s["config_sha256"] == start["config_sha256"]
                and s.get("rulegate_version") == start["rulegate_version"])
        if not same:
            raise TestRunError(f"test corpus {start['corpus_sha256'][:12]} was opened by run {run['run_id']} "
                               f"({run['status']}) with other rules, settings or RuleGate version; it is spent")
        retry_of.append(run["run_id"])
    return retry_of


def _check_retry_anchored(previous: list[dict[str, Any]], retry_of: list[str], anchor: tuple[str, bytes]) -> None:
    """A retry needs every retried ``started`` record committed in Git (see Anchoring)."""
    if not retry_of:
        return
    state, committed = anchor
    started = {(r.get("run_id"), r.get("record")) for r in map(json.loads, committed.splitlines())}
    for run in previous:
        if run["run_id"] in retry_of and (state != "tracked" or (run["run_id"], "started") not in started):
            raise TestRunError(f"run {run['run_id']} has no final record: before a retry, commit the log "
                               f"with its started record (log is {state}), so a removed final record "
                               "cannot pass for an interruption")


# --- the run ---------------------------------------------------------------------------

def _results(ev: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for rule in ev["rules"]:
        real = rule["by_source"].get("public_attack") or {}
        fp = rule.get("fp") or {}
        out.append({
            "file": Path(rule["file"]).name, "role": rule["role"], "error": bool(rule["error"]),
            "recall": real.get("recall_display"), "recall_status": real.get("recall_status"),
            "fp_status": fp.get("status"), "fp_alerts": fp.get("alerts"), "fp_per_10k": fp.get("per_10k"),
            "fp_lower_bound_per_10k": fp.get("lower_bound_per_10k"),
            "fp_upper_bound_per_10k": fp.get("upper_bound_per_10k"),
        })
    return out


def run_test_evaluation(cfg: dict[str, Any], log_path: str | Path,
                        evaluate_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None
                        ) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run the single test evaluation. Returns (completed record, evaluation).

    Raises TestRunError before writing anything if the run is refused. Any failure
    after ``started`` writes an ``aborted`` record and re-raises.
    """
    log_path = Path(log_path)
    evaluate_fn = evaluate_fn or evaluate
    datasets = sealed_test_datasets(cfg)
    if not datasets:
        raise TestRunError("no benign test dataset configured (benign.manifests)")
    head, rules = rule_provenance(cfg)
    attack = sorted(s.sha256 for m in cfg.get("manifests") or [] for s in load_manifest(m))
    run_id = uuid.uuid4().hex
    start = {
        "record": "started", "run_id": run_id, "at": _now(), "rulegate_version": __version__,
        "head_commit": head, "rules": rules,
        "corpus_sha256": corpus_fingerprint(datasets),
        "test_datasets": sorted(({"id": d.id, "sha256": d.sha256, "discarded": d.discarded} for d in datasets),
                                key=lambda x: str(x["id"])),
        "config_sha256": config_fingerprint(cfg), "attack_datasets": attack,
    }
    with run_lock(log_path):
        anchor = log_anchor(log_path)
        previous = runs(log_path)
        retry_of = _check_seal(previous, start)
        _check_retry_anchored(previous, retry_of, anchor)
        start["retry_of"] = retry_of
        start["log_anchor"] = anchor[0]
        _append(log_path, start)

        try:
            ev = evaluate_fn(cfg)
            _, after = rule_provenance(cfg)
            if after != rules:
                raise TestRunError("a rule file changed during the test run")
            if not ev.get("benign", {}).get("present"):
                raise TestRunError("the evaluation did not measure the benign test corpus")
        except BaseException as exc:  # includes KeyboardInterrupt: the run must not look final
            _append(log_path, {"record": "aborted", "run_id": run_id, "at": _now(), "reason": type(exc).__name__})
            raise

        benign = ev["benign"]
        completed = {
            "record": "completed", "run_id": run_id, "at": _now(),
            "n_eligible": benign["n"], "corpus_valid": benign["valid"],
            "invalid_reasons": benign["invalid_reasons"], "exclusions": benign["exclusions"],
            "results": _results(ev), "exit_code": ev["exit_code"],
        }
        _append(log_path, completed)
    ev["test_run"] = {"run_id": run_id, "status": FINAL, "corpus_sha256": start["corpus_sha256"],
                      "config_sha256": start["config_sha256"], "head_commit": head,
                      "retry_of": start["retry_of"], "log_anchor": start["log_anchor"]}
    return completed, ev


def render_log(entries: list[dict[str, Any]]) -> str:
    if not entries:
        return "No test run recorded."
    lines = ["| Run | Started (UTC) | Status | Corpus | Config | HEAD | N | Exit code |",
             "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for run in entries:
        s, c = run["started"], run.get("completed") or {}
        lines.append(f"| {run['run_id'][:12]} | {s['at']} | {run['status']} | {s['corpus_sha256'][:12]} | "
                     f"{s['config_sha256'][:12]} | {s['head_commit'][:12]} | {c.get('n_eligible', '-')} | "
                     f"{c.get('exit_code', '-')} |")
    return "\n".join(lines)
