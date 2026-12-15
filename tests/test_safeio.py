"""Untrusted inputs: YAML aliases, oversized and non-UTF-8 files, read-only SQL execution."""

import sqlite3

import pytest
import yaml
from conftest import OWN_RULE

from rulegate.cli import main
from rulegate.datasets import load_manifest
from rulegate.engine import load_events, run_query
from rulegate.gate import load_rule_version, read_rule_file
from rulegate.safeio import (
    MAX_YAML_BYTES,
    UnsafeInputError,
    check_yaml_text,
    load_yaml_file,
    load_yaml_text,
    read_text_limited,
)

BOMB = "a: &a [x, x, x, x, x, x, x, x, x]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]\nc: [*b, *b, *b]\n"


def test_aliases_are_refused_before_any_object_is_built():
    with pytest.raises(UnsafeInputError, match=r"YAML aliases are not allowed \(line 2\)"):
        load_yaml_text(BOMB, source="bomb.yml")
    assert load_yaml_text("a: [1, 2]\nb: '*not an alias*'\n") == {"a": [1, 2], "b": "*not an alias*"}


def test_python_tags_invalid_yaml_and_size_limit():
    with pytest.raises(UnsafeInputError, match="invalid YAML"):
        load_yaml_text("!!python/object/apply:os.system ['echo pwned']")
    with pytest.raises(UnsafeInputError, match="invalid YAML"):
        check_yaml_text("key: [unclosed")
    with pytest.raises(UnsafeInputError, match="exceeds the 10-byte limit"):
        check_yaml_text("key: a long value", max_bytes=10)


def test_files_must_be_small_and_utf8(tmp_path):
    big = tmp_path / "big.yaml"
    big.write_bytes(b"k: " + b"x" * 64)
    with pytest.raises(UnsafeInputError, match="67 bytes exceeds the 16-byte limit"):
        read_text_limited(big, max_bytes=16)
    latin = tmp_path / "latin.yaml"
    latin.write_bytes("k: caf\xe9\n".encode("latin-1"))
    with pytest.raises(UnsafeInputError, match=r"latin.yaml: not valid UTF-8 \(byte 6\)"):
        load_yaml_file(latin)
    bom = tmp_path / "bom.yaml"
    bom.write_bytes("\ufeffk: v\n".encode())
    assert load_yaml_file(bom) == {"k": "v"}


def test_crlf_checkout_has_the_same_text_and_digest(tmp_path):
    # Git for Windows checks rules out with CRLF (core.autocrlf): the digest must not change
    lf, crlf = tmp_path / "lf.yml", tmp_path / "crlf.yml"
    lf.write_bytes(OWN_RULE.read_bytes().replace(b"\r\n", b"\n"))
    crlf.write_bytes(lf.read_bytes().replace(b"\n", b"\r\n"))
    assert b"\r\n" in crlf.read_bytes()
    assert read_rule_file(crlf) == read_rule_file(lf) and "\r" not in (read_rule_file(crlf) or "")
    a = load_rule_version("baseline", "lf.yml", read_rule_file(lf))
    b = load_rule_version("candidate", "crlf.yml", read_rule_file(crlf))
    assert a.usable and a.sha256 == b.sha256


def test_a_rule_with_aliases_is_an_error_not_a_crash():
    text = OWN_RULE.read_text(encoding="utf-8") + "x-anchor: &anchor value\nx-alias: *anchor\n"
    version = load_rule_version("candidate", "rules/bomb.yml", text)
    assert not version.usable
    assert "rules/bomb.yml: YAML aliases are not allowed" in (version.error or "")
    assert version.queries == []


def test_oversized_rule_is_an_error():
    text = OWN_RULE.read_text(encoding="utf-8") + "#" * MAX_YAML_BYTES
    assert "exceeds" in (load_rule_version("candidate", "big.yml", text).error or "")


def test_validate_reports_hostile_rule_files(tmp_path, capsys):
    bomb = tmp_path / "bomb.yml"
    bomb.write_text(OWN_RULE.read_text(encoding="utf-8") + "x: &a 1\ny: *a\n", encoding="utf-8")
    latin = tmp_path / "latin.yml"
    latin.write_bytes(OWN_RULE.read_bytes().replace(b"title:", "title: caf\xe9".encode("latin-1"), 1))
    assert main(["--config", str(tmp_path / "none.yaml"), "validate", str(bomb)]) == 2
    assert "YAML aliases are not allowed" in capsys.readouterr().out
    assert main(["--config", str(tmp_path / "none.yaml"), "validate", str(latin)]) == 2
    assert "not valid UTF-8" in capsys.readouterr().err
    with pytest.raises(UnsafeInputError):
        read_rule_file(latin)


def test_manifest_with_aliases_is_refused(tmp_path):
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("base_url: &u https://example.invalid/\nmirror: *u\nscenarios: []\n", encoding="utf-8")
    with pytest.raises(UnsafeInputError, match="aliases"):
        load_manifest(manifest)
    manifest.write_text(yaml.safe_dump({"base_url": "https://example.invalid/", "scenarios": []}), encoding="utf-8")
    assert load_manifest(manifest) == []


@pytest.fixture
def conn():
    connection, _ = load_events([{"EventID": 10, "Channel": "c", "TargetImage": "C:\\x\\lsass.exe"},
                                 {"EventID": 1, "Channel": "c", "Image": "C:\\x\\cmd.exe"}])
    yield connection
    connection.close()


def test_generated_queries_may_only_read_the_events_table(conn):
    assert len(run_query(conn, "SELECT * FROM logs WHERE EventID = 10")) == 1
    assert run_query(conn, "SELECT * FROM logs WHERE lower(Image) LIKE '%cmd.exe'")[0]["EventID"] == 1
    # a field the data lacks is still added as an all-NULL column (done outside the authorizer)
    assert run_query(conn, "SELECT * FROM logs WHERE SourceUser = 'x'") == []
    for hostile in ("DELETE FROM logs", "UPDATE logs SET EventID = 0", "DROP TABLE logs",
                    "SELECT * FROM sqlite_master", "ATTACH DATABASE 'x.db' AS x",
                    "INSERT INTO logs (EventID) VALUES (1)", "PRAGMA writable_schema = 1"):
        with pytest.raises(sqlite3.DatabaseError, match=r"not authorized|prohibited"):
            run_query(conn, hostile)
    assert conn.execute("SELECT count(*) FROM logs").fetchone()[0] == 2  # nothing was changed
