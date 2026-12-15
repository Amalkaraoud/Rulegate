"""Every malformed attack manifest is refused with a clear reason, never half-loaded."""

import pytest
from conftest import dump_yaml

from rulegate.datasets import DatasetError, load_manifest

GOOD = {"id": "s1", "file": "s1.jsonl", "sha256": "a" * 64, "source_type": "public_attack", "technique": "T1003.001",
        "expected": [{"EventID": 10}]}


def write(tmp_path, data):
    p = tmp_path / "m.yaml"
    p.write_text(dump_yaml(data), encoding="utf-8")
    return p


@pytest.mark.parametrize("data, message", [
    (["not", "a", "mapping"], "needs base_url and scenarios"),
    ({"scenarios": []}, "needs base_url and scenarios"),
    ({"base_url": "http://x.invalid/", "scenarios": []}, "must use https"),
    ({"base_url": "https://x.invalid/", "scenarios": [GOOD, GOOD]}, "duplicate scenario id"),
    ({"base_url": "https://x.invalid/", "scenarios": [{**GOOD, "source_type": "rumour"}]}, "unknown source_type"),
    ({"base_url": "https://x.invalid/", "scenarios": [{**GOOD, "source_type": "benign_lab"}]}, "benign.manifests"),
    ({"base_url": "https://x.invalid/", "scenarios": [{**GOOD, "sha256": "zz"}]}, "64-char hex"),
    ({"base_url": "https://x.invalid/", "scenarios": [{**GOOD, "split": "train"}]}, "split must be one of"),
    ({"base_url": "https://x.invalid/", "scenarios": [{**GOOD, "file": "../x"}]}, "plain cache file name"),
    ({"base_url": "https://x.invalid/", "scenarios": [{**GOOD, "file": ".."}]}, "plain cache file name"),
    ({"base_url": "https://x.invalid/", "scenarios": [{**GOOD, "expected": []}]}, "at least one expected"),
    ({"base_url": "https://x.invalid/", "scenarios": [{**GOOD, "expected": [{}]}]}, "non-empty field-criteria"),
    ({"base_url": "https://x.invalid/", "scenarios": [{**GOOD, "must_not_alert": "x"}]}, "non-empty field-criteria"),
])
def test_bad_manifests_are_refused(tmp_path, data, message):
    with pytest.raises(DatasetError, match=message):
        load_manifest(write(tmp_path, data))


def test_good_manifest_inherits_defaults_and_provenance(tmp_path):
    scenarios = load_manifest(write(tmp_path, {
        "base_url": "https://x.invalid/data", "split": "heldout", "license": "CC0-1.0", "source": "lab",
        "defaults": {"must_not_alert": [{"Image|endswith": "\\svchost.exe"}]},
        "scenarios": [{**GOOD, "path": "dir with space/s1.jsonl", "sha256": "A" * 64}]}))
    (s,) = scenarios
    assert s.split == "heldout" and s.sha256 == "a" * 64
    assert s.url == "https://x.invalid/data/dir%20with%20space/s1.jsonl"
    assert s.must_not_alert == [{"Image|endswith": "\\svchost.exe"}]
    assert s.meta["license"] == "CC0-1.0"


def test_the_downloader_refuses_other_schemes():
    from rulegate.datasets import _default_opener
    for url in ("http://x.invalid/a", "ftp://x.invalid/a", "/etc/passwd"):
        with pytest.raises(DatasetError, match="only https:// and file://"):
            _default_opener(url, 1)
