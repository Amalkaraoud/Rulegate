"""Export Sysmon events from Windows event XML to one JSON event per line.

Input: the XML written on a lab host by
    wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml > sysmon.xml
(a sequence of <Event> elements without a root; a root element, an XML declaration
and a UTF-8 BOM are also accepted). Reading binary .evtx would need an extra
dependency, so it is out of scope.

Output: the flat format of the OTRF data used by RuleGate (integer EventID and
EventRecordID, Channel, Computer, then every EventData field by name).

Pseudonymisation (protocol 8) replaces user names, domains, host names, user
profile directories and account SIDs with stable keyed tokens (HMAC-SHA256).
Well-known system accounts and SIDs are kept, otherwise rule filters such as
``SourceUser|contains: 'AUTHORI'`` would stop matching and create false FP.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Iterator

EVENT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_FORBIDDEN = re.compile(r"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)
_DECL = re.compile(r"^\s*<\?xml[^>]*\?>", re.IGNORECASE)


class ExportError(Exception):
    pass


# --- XML parsing ---------------------------------------------------------------

def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _event_to_dict(elem: ET.Element) -> dict[str, Any]:
    out: dict[str, Any] = {}
    system = next((c for c in elem if _local(c.tag) == "System"), None)
    if system is not None:
        for child in system:
            name = _local(child.tag)
            if name == "Provider":
                out["Provider"] = child.get("Name")
            elif name == "TimeCreated":
                out["TimeCreated"] = child.get("SystemTime")
            elif name == "Security":
                if child.get("UserID"):
                    out["UserID"] = child.get("UserID")
            elif name in ("EventID", "EventRecordID", "Version", "Level", "Task", "Opcode"):
                text = (child.text or "").strip()
                out[name] = int(text) if text.isdigit() else text
            elif name in ("Channel", "Computer"):
                out[name] = (child.text or "").strip()
    data = next((c for c in elem if _local(c.tag) == "EventData"), None)
    if data is not None:
        for i, child in enumerate(c for c in data if _local(c.tag) == "Data"):
            out[child.get("Name") or f"Data{i}"] = child.text
    return out


def _chunks(path: Path, size: int = 1 << 16) -> Iterator[str]:
    """Yield text chunks without BOM or XML declaration; refuse DTD and entities."""
    tail = ""
    with path.open(encoding="utf-8-sig") as fh:
        first = True
        while True:
            chunk = fh.read(size)
            if not chunk:
                break
            if first:
                chunk, first = _DECL.sub("", chunk, count=1), False
            if _FORBIDDEN.search(tail + chunk):
                raise ExportError("DTD or entity declarations are not allowed in event XML")
            tail = chunk[-16:]
            yield chunk


def iter_xml_events(path: str | Path) -> Iterator[dict[str, Any]]:
    """Stream <Event> elements from wevtutil XML, with or without a root element."""
    parser = ET.XMLPullParser(events=("end",))
    parser.feed("<RuleGateRoot>")
    try:
        for chunk in _chunks(Path(path)):
            parser.feed(chunk)
            yield from _drain(parser)
        parser.feed("</RuleGateRoot>")
        yield from _drain(parser)
        parser.close()
    except ET.ParseError as exc:
        raise ExportError(f"malformed event XML: {exc}") from exc


def _drain(parser: ET.XMLPullParser) -> Iterator[dict[str, Any]]:
    for _, elem in parser.read_events():
        if _local(elem.tag) == "Event":
            yield _event_to_dict(elem)
            elem.clear()


# --- pseudonymisation ----------------------------------------------------------

# Domains of built-in accounts. "AUTHORI"/"AUTORI" cover localised names of
# NT AUTHORITY (AUTORITE NT, NT-AUTORITÄT, AUTORIDADE NT, AUTORITÀ NT ...).
_KEEP_DOMAIN = re.compile(r"AUTHORI|AUTORI|^NT SERVICE$|^BUILTIN$|^Window Manager$|^Font Driver Host$|^IIS APPPOOL$",
                          re.IGNORECASE)
_KEEP_NAMES = {"system", "local service", "network service", "-", ""}
_KEEP_PROFILES = {"public", "default", "default user", "all users"}
_PROFILE = re.compile(r"(?i)(\\Users\\)([^\\\"'|]+)")
_ACCOUNT_SID = re.compile(r"(?i)\bS-1-5-21(?:-\d+){3,4}\b")  # domain/local accounts only
ACCOUNT_FIELDS = {"sourceuser", "targetuser", "user", "subjectusername", "targetusername"}
HOST_FIELDS = {"computer", "hostname", "workstationname"}


def _whole(name: str) -> re.Pattern:
    """Whole-name match: host "PC" must not touch "pcasvc.dll"."""
    return re.compile(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])", re.IGNORECASE)


class Pseudonymizer:
    """Keyed, deterministic pseudonymisation.

    ``learn`` records the private identifiers of an event (host names, user and
    domain names, profile directories). ``event`` replaces them in the dedicated
    fields and, as whole names, in every free-text field. ``export`` learns from
    the whole file first, so a name is replaced even where it appears before the
    account that reveals it.
    """

    def __init__(self, key: bytes):
        if not key:
            raise ExportError("pseudonymisation key is empty")
        self._key = key
        self._names: dict[str, tuple[str, str]] = {}  # lower name -> (kind, original)
        self._patterns: list[tuple[re.Pattern, str]] | None = None

    def token(self, kind: str, value: str) -> str:
        digest = hmac.new(self._key, f"{kind}:{value.strip().lower()}".encode("utf-8"), hashlib.sha256)
        return f"{kind}-{digest.hexdigest()[:12]}"

    # -- learning --------------------------------------------------------------
    def _add(self, kind: str, name: str) -> None:
        name = name.strip()
        if name and name.lower() not in _KEEP_NAMES and name.lower() not in self._names:
            self._names[name.lower()] = (kind, name)
            self._patterns = None

    def learn(self, event: dict[str, Any]) -> None:
        for key, value in event.items():
            if not isinstance(value, str) or not value:
                continue
            k = key.lower()
            if k in HOST_FIELDS:
                self._add("host", value)
                self._add("host", value.split(".", 1)[0])
            elif k in ACCOUNT_FIELDS and "\\" in value:
                domain, name = value.split("\\", 1)
                if not _KEEP_DOMAIN.search(domain.strip()):
                    self._add("dom", domain)
                    self._add("user", name)
            elif k in ACCOUNT_FIELDS:
                self._add("user", value)
            for m in _PROFILE.finditer(value):
                if m.group(2).lower() not in _KEEP_PROFILES:
                    self._add("user", m.group(2))

    def private_names(self) -> list[str]:
        return [original for _, original in self._names.values()]

    # -- replacement -----------------------------------------------------------
    def account(self, value: str) -> str:
        if "\\" in value:
            domain, name = value.split("\\", 1)
            if _KEEP_DOMAIN.search(domain.strip()):
                return value
            return f"{self.token('dom', domain)}\\{self.token('user', name)}"
        return value if value.strip().lower() in _KEEP_NAMES else self.token("user", value)

    def host(self, value: str) -> str:
        return self.token("host", value.split(".", 1)[0])  # same token for WS01 and WS01.corp.example

    def _name_patterns(self) -> list[tuple[re.Pattern, str]]:
        if self._patterns is None:
            items = sorted(self._names.values(), key=lambda kv: len(kv[1]), reverse=True)
            self._patterns = [(_whole(name), self.host(name) if kind == "host" else self.token(kind, name))
                              for kind, name in items]
        return self._patterns

    def text(self, value: str) -> str:
        value = _PROFILE.sub(
            lambda m: m.group(0) if m.group(2).lower() in _KEEP_PROFILES else m.group(1) + self.token("user", m.group(2)),
            value)
        value = _ACCOUNT_SID.sub(lambda m: self.token("sid", m.group(0)), value)
        for pattern, replacement in self._name_patterns():
            value = pattern.sub(replacement, value)
        return value

    def event(self, event: dict[str, Any]) -> dict[str, Any]:
        self.learn(event)
        out = {}
        for key, value in event.items():
            k = key.lower()
            if not isinstance(value, str):
                out[key] = value
            elif k in HOST_FIELDS:
                out[key] = self.host(value) if value else value
            elif k in ACCOUNT_FIELDS:
                out[key] = self.account(value)
            else:
                out[key] = self.text(value)
        return out

    def leaks(self, line: str) -> int:
        """Number of learned private names still present (whole names) in a line."""
        return sum(1 for name in self.private_names() if _whole(name).search(line))


# --- export ----------------------------------------------------------------------

def export(input_path: str | Path, output_path: str | Path, pseudonymizer: Pseudonymizer | None) -> int:
    """Write one JSON event per line; returns the number of events.

    With a pseudonymizer: pass 1 learns every private identifier of the file,
    pass 2 writes the pseudonymised events, pass 3 checks that no learned
    identifier remains. Nothing is written unless every pass succeeds.
    """
    out = Path(output_path)
    tmp = out.with_suffix(out.suffix + ".part")
    count = 0
    try:
        if pseudonymizer is not None:
            for event in iter_xml_events(input_path):
                pseudonymizer.learn(event)
        with tmp.open("w", encoding="utf-8", newline="\n") as fh:
            for event in iter_xml_events(input_path):
                if pseudonymizer is not None:
                    event = pseudonymizer.event(event)
                fh.write(json.dumps(event, ensure_ascii=False) + "\n")
                count += 1
        if pseudonymizer is not None:
            with tmp.open(encoding="utf-8") as fh:
                # json.dumps doubles backslashes; check the decoded values, not the raw line.
                leaked = sum(pseudonymizer.leaks(" ".join(str(v) for v in json.loads(line).values()))
                             for line in fh)
            if leaked:
                raise ExportError(f"pseudonymised output still contains {leaked} private identifier(s); "
                                  "nothing was written")
        tmp.replace(out)
    finally:
        if tmp.exists():
            tmp.unlink()
    return count
