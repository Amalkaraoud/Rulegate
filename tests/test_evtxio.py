"""EVTX reading, normalisation and hostile-archive handling."""

import io
import shutil
import tarfile

import pytest
from conftest import ROOT

from rulegate.datasets import DatasetError
from rulegate.evtxio import ReadReport, extract_member, iter_evtx, normalize_record

FIXTURE = ROOT / "tests" / "fixtures" / "evtx" / "e2m-lsassy-comsvcs.evtx"


def test_fixture_is_read_completely():
    report = ReadReport(FIXTURE.name)
    events = list(iter_evtx(FIXTURE, report))
    assert report.as_dict() == {"source": FIXTURE.name, "records": 14, "parse_errors": 0,
                                "reader_errors": [], "truncated": False}
    [access] = [e for e in events if e["EventID"] == 10]
    assert access["SourceImage"].endswith("\\rundll32.exe")
    assert access["GrantedAccess"] == "0x1fffff"
    assert access["Channel"] == "Microsoft-Windows-Sysmon/Operational"
    assert access["Computer"] == "FS03.offsec.lan"
    assert access["Provider_Name"] == "Microsoft-Windows-Sysmon"
    assert access["TimeCreated"].endswith("Z") and isinstance(access["EventRecordID"], int)


def test_corrupt_file_stops_and_is_reported(tmp_path):
    damaged = tmp_path / "damaged.evtx"
    data = bytearray(FIXTURE.read_bytes())
    for offset in range(0x1300, 0x1300 + 4096):  # overwrite the middle of the first chunk
        data[offset] = 0xFF
    damaged.write_bytes(bytes(data))
    report = ReadReport(damaged.name)
    events = list(iter_evtx(damaged, report))
    assert len(events) < 14
    assert report.truncated or report.parse_errors
    assert report.reader_errors


def test_reader_exception_is_recorded(monkeypatch):
    class Broken:
        def records_json(self):
            yield {"data": "{\"Event\": {\"System\": {\"EventID\": 1}}}", "event_record_id": 1}
            yield {"data": "not json", "event_record_id": 2}
            raise RuntimeError("Failed to parse record number 3")

    monkeypatch.setattr("rulegate.evtxio._parser", lambda path: Broken())
    report = ReadReport("x")
    events = list(iter_evtx("x.evtx", report))
    assert [e["EventID"] for e in events] == [1]
    assert report.records == 2 and report.parse_errors == 1 and report.truncated
    assert report.reader_errors == ["record 2: no usable EventID", "Failed to parse record number 3"]


def test_normalize_record_shapes():
    assert normalize_record({}) is None
    assert normalize_record({"Event": {"System": {"EventID": "x"}}}) is None
    record = {"Event": {
        "System": {"EventID": {"#text": "4688", "#attributes": {"Qualifiers": ""}}, "Channel": "Security",
                   "Computer": "h", "EventRecordID": 7},
        "EventData": {"#attributes": {"Name": "x"}, "NewProcessName": "a.exe", "List": [1, 2],
                      "Obj": {"k": "v"}, "Text": {"#text": "t"}},
        "UserData": {"Inner": {"#attributes": {}, "Param": "p", "NewProcessName": "ignored"}, "Scalar": "s"},
    }}
    out = normalize_record(record)
    assert out["EventID"] == 4688 and out["NewProcessName"] == "a.exe"
    assert out["List"] == "[1, 2]" and out["Obj"] == '{"k": "v"}' and out["Text"] == "t"
    assert out["Param"] == "p" and "Provider_Name" not in out and "TimeCreated" not in out


def _tar(path, members):
    with tarfile.open(path, "w:gz") as tf:
        for name, payload, kind in members:
            info = tarfile.TarInfo(name)
            if kind == "file":
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            elif kind == "symlink":
                info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
                tf.addfile(info)
            else:
                info.type = tarfile.DIRTYPE
                tf.addfile(info)


def test_extract_member_writes_one_flat_file(tmp_path):
    archive = tmp_path / "a.tgz"
    _tar(archive, [("../../evil/Microsoft-Windows-Sysmon%4Operational.evtx", b"abc", "file"),
                   ("other.txt", b"x", "file")])
    out = extract_member(archive, "Microsoft-Windows-Sysmon%4Operational.evtx", tmp_path / "dest", 10)
    assert out == tmp_path / "dest" / "Microsoft-Windows-Sysmon_4Operational.evtx"
    assert out.read_bytes() == b"abc"
    assert sorted(p.name for p in (tmp_path / "dest").iterdir()) == [out.name]
    assert not (tmp_path / "evil").exists()


@pytest.mark.parametrize("members, name, message", [
    ([("a/x.evtx", b"1", "file"), ("b/x.evtx", b"2", "file")], "x.evtx", "exactly one"),
    ([("y.evtx", b"1", "file")], "x.evtx", "exactly one"),
    ([("x.evtx", b"", "symlink")], "x.evtx", "not a regular file"),
    ([("x.evtx", b"", "dir")], "x.evtx", "not a regular file"),
    ([("x.evtx", b"0123456789A", "file")], "x.evtx", "above the limit"),
])
def test_extract_member_refusals(tmp_path, members, name, message):
    archive = tmp_path / "a.tgz"
    _tar(archive, members)
    with pytest.raises(DatasetError, match=message):
        extract_member(archive, name, tmp_path / "dest", 10)


def test_extract_member_checks_disk_space(tmp_path, monkeypatch):
    archive = tmp_path / "a.tgz"
    _tar(archive, [("x.evtx", b"12345", "file")])
    monkeypatch.setattr(shutil, "disk_usage", lambda p: shutil._ntuple_diskusage(10, 10, 1))
    with pytest.raises(DatasetError, match="not enough disk space"):
        extract_member(archive, "x.evtx", tmp_path / "dest", 100)
