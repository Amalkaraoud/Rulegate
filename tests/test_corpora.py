"""Public benign corpora: manifest, fetch through file://, preparation, staleness, loading."""

import gzip
import hashlib
import io
import json
import tarfile

import pytest
import yaml
from conftest import ROOT, dump_yaml

from rulegate.benign import Denominator
from rulegate.corpora import (
    fetch_asset,
    host_key,
    load_jsonl_corpus,
    load_public_corpus,
    load_public_manifest,
    prepare_asset,
    prepared_paths,
    read_prepared,
    short_host,
)
from rulegate.datasets import DatasetError, DatasetIntegrityError

FIXTURE = ROOT / "tests" / "fixtures" / "evtx" / "e2m-lsassy-comsvcs.evtx"
MEMBER = "Microsoft-Windows-Sysmon%4Operational.evtx"
DENOM = Denominator()


def _archive(path, payload: bytes, member=f"evtx/{MEMBER}"):
    with tarfile.open(path, "w:gz") as tf:
        info = tarfile.TarInfo(member)
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def mirror(tmp_path):
    """A local mirror (folder name with a space) holding three archives, and its manifest."""
    remote = tmp_path / "remote mirror"
    remote.mkdir()
    payload = FIXTURE.read_bytes()
    shas = {name: _archive(remote / f"{name}.tgz", payload) for name in ("dev-a", "test-a", "test-b")}
    manifest = tmp_path / "public.yaml"
    manifest.write_text(yaml.safe_dump({
        "source": "fixture", "license": "CC0-1.0", "category": "presumed_benign",
        "base_url": remote.as_uri(), "member": MEMBER,
        "assets": [
            {"id": "dev-a", "file": "dev-a.tgz", "sha256": shas["dev-a"], "host": "FS03", "split": "dev"},
            {"id": "test-a", "file": "test-a.tgz", "sha256": shas["test-a"], "host": "FS03.offsec.lan",
             "split": "test", "size": (remote / "test-a.tgz").stat().st_size},
            {"id": "test-b", "file": "test-b.tgz", "sha256": shas["test-b"], "host": "other-host",
             "split": "test"},
        ]}), encoding="utf-8")
    return manifest, tmp_path / "cache"


def _prepare_all(manifest_path, cache):
    m = load_public_manifest(manifest_path)
    for asset in m.assets:
        path, status = fetch_asset(asset, cache)
        assert status == "downloaded" and path.exists()
        assert fetch_asset(asset, cache)[1] == "cached"
        prepare_asset(asset, cache, DENOM)
    return m


def test_prepare_and_load(mirror):
    manifest_path, cache = mirror
    m = _prepare_all(manifest_path, cache)
    asset = m.assets[1]
    meta, path = read_prepared(asset, cache, DENOM)
    assert meta["eligible"] == 1 and meta["read"]["records"] == 14
    assert meta["exclusions"]["other_event_id"] == 13
    assert meta["span"]["hours"] >= 0 and meta["span"]["first"].endswith("Z")
    assert not (cache / "tmp").exists()  # extraction folder removed
    first = path.read_bytes()
    prepare_asset(asset, cache, DENOM)
    assert path.read_bytes() == first  # deterministic output (gzip mtime 0, sorted keys)
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        [event] = [json.loads(line) for line in fh]
    assert event["GrantedAccess"] == "0x1fffff"

    test = load_public_corpus(m, cache, DENOM, "test")
    assert test.n == 1  # test-b is the same log: its event is a cross-asset duplicate
    assert set(test.hosts) == {"fs03", "other-host"}
    assert any("duplicated across assets" in q for q in test.quality)
    assert any("other computer(s) ['fs03']" in q for q in test.quality)
    assert test.summary()["eligible"] == 1 and len(test.fingerprint) == 64
    dev = load_public_corpus(m, cache, DENOM, "dev")
    assert dev.n == 1 and [a["id"] for a in dev.assets] == ["dev-a"]
    with pytest.raises(ValueError):
        load_public_corpus(m, cache, DENOM, "heldout")


def test_stale_and_tampered_prepared_files_are_refused(mirror):
    manifest_path, cache = mirror
    m = _prepare_all(manifest_path, cache)
    asset = m.assets[0]
    with pytest.raises(DatasetError, match="denominator definition changed"):
        read_prepared(asset, cache, Denominator(event_id=1))
    out_path, meta_path = prepared_paths(asset, cache)
    meta = json.loads(meta_path.read_text())
    meta_path.write_text(json.dumps({**meta, "format": 0, "archive_sha256": "0" * 64}))
    with pytest.raises(DatasetError, match="preparation format changed, archive pin changed"):
        read_prepared(asset, cache, DENOM)
    meta_path.write_text(json.dumps(meta))
    out_path.write_bytes(out_path.read_bytes() + b"x")
    with pytest.raises(DatasetIntegrityError, match="modified after preparation"):
        read_prepared(asset, cache, DENOM)
    out_path.unlink()
    with pytest.raises(DatasetError, match="not prepared"):
        read_prepared(asset, cache, DENOM)


def test_prepare_refuses_missing_or_modified_archives(mirror):
    manifest_path, cache = mirror
    asset = load_public_manifest(manifest_path).assets[0]
    with pytest.raises(DatasetError, match="not downloaded"):
        prepare_asset(asset, cache, DENOM)
    path, _ = fetch_asset(asset, cache)
    path.write_bytes(path.read_bytes() + b"tampered")
    with pytest.raises(DatasetIntegrityError, match="pinned SHA-256"):
        prepare_asset(asset, cache, DENOM)


def test_prepare_cleans_up_after_a_failed_extraction(mirror, tmp_path):
    manifest_path, cache = mirror
    asset = load_public_manifest(manifest_path).assets[0]
    fetch_asset(asset, cache)
    with pytest.raises(DatasetError, match="above the limit"):
        prepare_asset(asset, cache, DENOM, max_extract_bytes=10)
    out_path, _ = prepared_paths(asset, cache)
    assert not out_path.exists() and not out_path.with_suffix(".part").exists()
    assert not (cache / "tmp").exists()


@pytest.mark.parametrize("change, message", [
    ({"assets": []}, "needs assets"),
    ({"category": "synthetic"}, "category must be one of"),
    ({"base_url": "http://example.org/"}, "base_url must use https"),
    ({"assets": [{"id": "a", "file": "a.tgz", "sha256": "0" * 64, "split": "test"}] * 2}, "duplicate asset id"),
    ({"assets": [{"id": "a", "file": "a.tgz", "sha256": "xyz", "split": "test"}]}, "64-char hex"),
    ({"assets": [{"id": "a", "file": "a.tgz", "sha256": "0" * 64, "split": "heldout"}]}, "split must be"),
    ({"member": None}, "no member"),
    ({"assets": [{"id": "a", "file": "x/a.tgz", "sha256": "0" * 64, "split": "test"}]}, "plain file name"),
])
def test_public_manifest_validation(tmp_path, change, message):
    data = {"category": "presumed_benign", "base_url": "https://example.org/r", "member": MEMBER,
            "assets": [{"id": "a", "file": "a.tgz", "sha256": "0" * 64, "split": "test"}]}
    data.update(change)
    path = tmp_path / "m.yaml"
    path.write_text(dump_yaml(data), encoding="utf-8")
    with pytest.raises(DatasetError, match=message):
        load_public_manifest(path)


def test_repository_public_manifest_parses():
    m = load_public_manifest(ROOT / "datasets" / "benign" / "evtx_baseline.yaml")
    assert m.category == "presumed_benign" and m.license == "Apache-2.0"
    assert {a.split for a in m.assets} == {"dev", "test"} and len(m.assets) == 7
    assert all(a.url.startswith("https://github.com/NextronSystems/evtx-baseline/releases/download/")
               for a in m.assets)


def _event(record, host="h1", access="0x1000", **extra):
    return {"EventID": 10, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": host,
            "EventRecordID": record, "UtcTime": "2026-01-05 08:00:00.000", "SourceImage": "C:\\a.exe",
            "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": access, **extra}


def _jsonl_manifest(tmp_path, files, category="validated_benign"):
    entries = []
    for name, events, split, host in files:
        p = tmp_path / name
        p.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
        entries.append({"file": name, "sha256": hashlib.sha256(p.read_bytes()).hexdigest(), "host": host,
                        "hours": 12, "split": split})
    path = tmp_path / "jsonl.yaml"
    data = {"name": "lab2", "category": category, "files": entries}
    if category == "validated_benign":  # since 0.4 a validated corpus names its review record
        data["validation"] = _validation(tmp_path)
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def _validation(folder, text="Reviewed every alert of hosts h1 and h2: no attack activity.\n"):
    record = folder / "review.md"
    record.write_text(text, encoding="utf-8")
    return {"by": "Reviewer One (fictitious)", "date": "2026-12-15", "method": "manual review of every alert",
            "record": "review.md", "record_sha256": hashlib.sha256(record.read_bytes()).hexdigest()}


def test_validated_benign_needs_a_review_record(tmp_path):
    # v0.4: one line `category: validated_benign` promoted a presumed-benign corpus with no evidence.
    path = _jsonl_manifest(tmp_path, [("a.jsonl", [_event(1)], "test", "h")])
    data = yaml.safe_load(path.read_text())
    assert load_jsonl_corpus(path, DENOM, "test").category == "validated_benign"
    for change, error, message in [
        ({"validation": None}, DatasetError, "needs a validation record"),
        ({"validation": {**data["validation"], "by": ""}}, DatasetError, "validation.by"),
        ({"validation": {**data["validation"], "date": "yesterday"}}, DatasetError, "validation.date"),
        ({"validation": {**data["validation"], "record": "../outside.md"}}, DatasetError, "validation.record"),
        ({"validation": {**data["validation"], "record": "absent.md"}}, DatasetError, "not found"),
        ({"validation": {**data["validation"], "record_sha256": "0" * 64}}, DatasetIntegrityError, "SHA-256"),
    ]:
        path.write_text(yaml.safe_dump({**data, **change}), encoding="utf-8")
        with pytest.raises(error, match=message):
            load_jsonl_corpus(path, DENOM, "test")


def test_public_manifest_validated_benign_needs_a_review_record(tmp_path):
    data = {"category": "validated_benign", "base_url": "https://example.org/r", "member": MEMBER,
            "assets": [{"id": "a", "file": "a.tgz", "sha256": "a" * 64, "split": "test"}]}
    path = tmp_path / "public.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(DatasetError, match="needs a validation record"):
        load_public_manifest(path)
    path.write_text(yaml.safe_dump({**data, "validation": _validation(tmp_path)}), encoding="utf-8")
    assert load_public_manifest(path).category == "validated_benign"


def test_jsonl_corpus(tmp_path):
    path = _jsonl_manifest(tmp_path, [
        ("a.jsonl", [_event(1), _event(1), _event(2, GrantedAccess=""), _event(3, EventID=1)], "test", "H1.corp"),
        ("b.jsonl", [_event(1, host="h2")], "test", "h2"),
        ("d.jsonl", [_event(9)], "dev", "h1"),
    ])
    c = load_jsonl_corpus(path, DENOM, "test")
    assert c.n == 2 and c.hosts == {"h1": {"events": 1, "hours": 12.0}, "h2": {"events": 1, "hours": 12.0}}
    assert c.assets[0]["excluded"] == {"duplicate": 1, "invalid_base_fields": 1, "other_event_id": 1}
    assert any("invalid base fields" in q for q in c.quality)
    assert load_jsonl_corpus(path, DENOM, "dev").n == 1
    empty = _jsonl_manifest(tmp_path, [("e.jsonl", [_event(1)], "dev", "h")], category="synthetic")
    assert load_jsonl_corpus(empty, DENOM, "test").quality == [f"no test file in {empty}"]


def test_jsonl_corpus_errors(tmp_path):
    path = _jsonl_manifest(tmp_path, [("a.jsonl", [_event(1)], "test", "h")])
    data = yaml.safe_load(path.read_text())
    for change, error, message in [
        ({"files": []}, DatasetError, "needs files"),
        ({"category": "real"}, DatasetError, "category must be one of"),
        ({"files": [dict(data["files"][0], split="x")]}, DatasetError, "split must be one of"),
        ({"files": [dict(data["files"][0], file="missing.jsonl")]}, DatasetError, "not found"),
        ({"files": [dict(data["files"][0], sha256="0" * 64)]}, DatasetIntegrityError, "SHA-256 mismatch"),
    ]:
        path.write_text(yaml.safe_dump({**data, **change}), encoding="utf-8")
        with pytest.raises(error, match=message):
            load_jsonl_corpus(path, DENOM, "test")


def test_host_names():
    assert short_host("WIN-X.corp.example") == "win-x" == short_host("win-x")
    assert short_host(None) == "?" and short_host(".x") == "?"
    assert host_key({"computer": "A.b"}) == "a"
