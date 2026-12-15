import hashlib
import zipfile

import pytest
import yaml
from conftest import FIXTURES, ROOT

from rulegate.datasets import (
    DatasetIntegrityError,
    fetch_scenario,
    iter_events,
    load_manifest,
)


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
                       "source_type": "synthetic", "technique": "T1003.001",
                       "expected": [{"TargetImage|endswith": "\\lsass.exe"}]}],
    }), encoding="utf-8")
    return load_manifest(manifest)[0]


def test_download_then_cached_without_network(tmp_path):
    scenario = make_manifest(tmp_path, None)
    cache = tmp_path / "cache"
    path, status = fetch_scenario(scenario, cache)
    assert status == "downloaded" and path.exists()

    def no_network(url, *args, **kwargs):
        raise AssertionError("a valid cached file must not be downloaded again")

    path, status = fetch_scenario(scenario, cache, opener=no_network)
    assert status == "cached"
    assert sum(1 for _ in iter_events(path)) == 6


def test_sha_mismatch_fails_clearly_and_keeps_nothing(tmp_path):
    scenario = make_manifest(tmp_path, "0" * 64)
    cache = tmp_path / "cache"
    pattern = r"SHA-256 mismatch for sample\.zip.*expected 0{64}, got [0-9a-f]{64}"
    with pytest.raises(DatasetIntegrityError, match=pattern):
        fetch_scenario(scenario, cache)
    assert list(cache.iterdir()) == []


def test_attack_manifest_uses_field_criteria_only():
    scenarios = load_manifest(ROOT / "datasets" / "attack" / "manifest.yaml")
    assert len(scenarios) == 4
    assert {s.split for s in scenarios} == {"dev"}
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


class _Response:
    """A download that does not announce its size (no Content-Length)."""

    def __init__(self, size, headers=None):
        self._left, self.headers = size, headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, n):
        chunk = min(n, self._left)
        self._left -= chunk
        return b"x" * chunk


@pytest.mark.parametrize("headers", [{}, {"Content-Length": "not-a-number"}])
def test_download_is_stopped_at_the_limit_even_without_an_announced_size(tmp_path, headers):
    from rulegate.datasets import DatasetError
    scenario = make_manifest(tmp_path, None)
    cache = tmp_path / "cache"
    with pytest.raises(DatasetError, match="download exceeded 1,000 bytes and was stopped"):
        fetch_scenario(scenario, cache, opener=lambda url: _Response(1001, headers), max_bytes=1000)
    assert list(cache.iterdir()) == []


def test_announced_size_above_the_limit_is_refused_before_reading(tmp_path):
    from rulegate.datasets import DatasetError
    scenario = make_manifest(tmp_path, None)
    with pytest.raises(DatasetError, match="announces 5,000 bytes"):
        fetch_scenario(scenario, tmp_path / "c", opener=lambda url: _Response(10**9, {"Content-Length": "5000"}),
                       max_bytes=1000)
