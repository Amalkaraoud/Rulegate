import hashlib
import zipfile

import pytest
import yaml

from rulegate.datasets import (
    DatasetIntegrityError,
    fetch_scenario,
    iter_events,
    load_manifest,
)

from conftest import FIXTURES, ROOT


def make_manifest(tmp_path, sha):
    src = tmp_path / "remote"
    src.mkdir()
    archive = src / "sample.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.write(FIXTURES / "sysmon_eid10.jsonl", "sample.json")
    digest = sha or hashlib.sha256(archive.read_bytes()).hexdigest()
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(yaml.safe_dump({
        "base_url": src.as_uri() + "/",
        "scenarios": [{"id": "sample", "file": "sample.zip", "sha256": digest,
                       "source_type": "synthetic", "technique": "T1003.001", "expected": []}],
    }), encoding="utf-8")
    return load_manifest(manifest)[0]


def test_download_then_cached_without_network(tmp_path):
    scenario = make_manifest(tmp_path, None)
    cache = tmp_path / "cache"
    path, status = fetch_scenario(scenario, cache)
    assert status == "downloaded" and path.exists()

    def no_network(url):
        raise AssertionError("a valid cached file must not be downloaded again")

    path, status = fetch_scenario(scenario, cache, opener=no_network)
    assert status == "cached"
    assert sum(1 for _ in iter_events(path)) == 6


def test_sha_mismatch_fails_clearly_and_keeps_nothing(tmp_path):
    scenario = make_manifest(tmp_path, "0" * 64)
    cache = tmp_path / "cache"
    with pytest.raises(DatasetIntegrityError, match="SHA-256 mismatch for sample.zip.*expected 0{64}, got [0-9a-f]{64}"):
        fetch_scenario(scenario, cache)
    assert list(cache.iterdir()) == []


def test_attack_manifest_uses_field_criteria_only():
    scenarios = load_manifest(ROOT / "datasets" / "attack" / "manifest.yaml")
    assert len(scenarios) == 3
    for s in scenarios:
        assert s.source_type == "public_attack"
        assert s.url.startswith("https://raw.githubusercontent.com/OTRF/Security-Datasets/"
                                "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/")
        assert s.meta["license"] == "MIT" and s.meta["author"] and s.meta["source"]
        assert s.expected
        for criteria in s.expected:
            assert criteria["EventID"] == 10
            assert criteria["TargetImage|endswith"].lower() == "\\lsass.exe"
            assert not {"line", "line_number", "lineno", "offset", "index"} & {k.lower() for k in criteria}
