"""Export Sysmon events from Windows event XML to one JSON event per line.

Input: the event XML written on a lab host by ``lab/collect.ps1`` (UTF-8, one
<Events> root) or by
    wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml > sysmon.xml
(a sequence of <Event> elements without a root). UTF-8 with or without BOM and
UTF-16 (what ``>`` writes in Windows PowerShell 5.1) are accepted, as is an XML
declaration. Reading binary .evtx would need an extra dependency, so it is out of
scope.

Output: the flat format of the OTRF data used by RuleGate (integer EventID and
EventRecordID, Channel, Computer, then every EventData field by name).

Pseudonymisation (protocol 8) replaces user names, domains, host names, user
profile directories and account SIDs with stable keyed tokens (HMAC-SHA256).
Well-known system accounts and SIDs are kept, otherwise rule filters such as
``SourceUser|contains: 'AUTHORI'`` would stop matching and create false FP.

System domains are recognised by exact name (``_SYSTEM_DOMAINS``), never by a
substring: a domain such as ``AUTORITECH`` only looks like ``AUTORITE NT``
and is pseudonymised. A localised system domain missing from the list is
pseudonymised too (fail-closed: privacy first); rules that filter on it then see
a token, which can only add alerts, never hide one. ``residual_identifiers``
checks the output independently of what was learned.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .benign import event_time
from .datasets import sha256_file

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


def _encoding(path: Path) -> str:
    """UTF-16 when the file starts with a UTF-16 BOM or looks like UTF-16 text, else UTF-8."""
    with path.open("rb") as fh:
        head = fh.read(2)
    if head in (b"\xff\xfe", b"\xfe\xff"):
        return "utf-16"
    if len(head) == 2 and head[0] != 0 and head[1] == 0:
        return "utf-16-le"
    if len(head) == 2 and head[0] == 0 and head[1] != 0:
        return "utf-16-be"
    return "utf-8-sig"


def _chunks(path: Path, size: int = 1 << 16) -> Iterator[str]:
    """Yield text chunks without BOM or XML declaration; refuse DTD and entities."""
    tail = ""
    with path.open(encoding=_encoding(path)) as fh:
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
    parser: ET.XMLPullParser[ET.Element] = ET.XMLPullParser(events=("end",))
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
    except UnicodeDecodeError as exc:
        raise ExportError(f"event XML is neither UTF-8 nor UTF-16: {exc}") from exc


def _drain(parser: ET.XMLPullParser[ET.Element]) -> Iterator[dict[str, Any]]:
    for item in parser.read_events():
        elem: object = item[-1]  # only "end" events are requested: an Element
        if isinstance(elem, ET.Element) and _local(elem.tag) == "Event":
            yield _event_to_dict(elem)
            elem.clear()


# --- pseudonymisation ----------------------------------------------------------

# Domains of built-in accounts, by exact (casefolded) name. NT AUTHORITY is
# localised (fr, de, es, pt, it below); a localisation missing here is pseudonymised.
_SYSTEM_DOMAINS = frozenset(d.casefold() for d in (
    "NT AUTHORITY", "AUTORITE NT", "AUTORITÉ NT", "NT-AUTORITÄT", "AUTORIDAD NT", "AUTORIDADE NT",
    "AUTORITÀ NT", "NT SERVICE", "BUILTIN", "Window Manager", "Font Driver Host"))
# Domains kept for their meaning whose account names are chosen by people
# (``IIS APPPOOL\<site>`` names a customer's site): the name is pseudonymised.
_NAMED_DOMAINS = frozenset({"iis apppool"})
_KEEP_NAMES = {"system", "local service", "network service", "-", ""}
_KEEP_PROFILES = {"public", "default", "default user", "all users"}
_PROFILE = re.compile(r"(?i)(\\Users\\)([^\\\"'|]+)")
# Domain/local accounts (S-1-5-21) and Microsoft Entra ID accounts (S-1-12-1).
_ACCOUNT_SID = re.compile(r"(?i)\bS-1-(?:5-21|12-1)(?:-\d+){3,4}\b")
_TOKEN = re.compile(r"(?:host|dom|user|sid)-[0-9a-f]{12}")
# Substring filters of public rules (SigmaHQ: SourceUser|contains AUTHORI / AUTORI)
# match these private look-alike domains in raw data but not their tokens.
_LOOKALIKE = re.compile(r"AUTHORI|AUTORI", re.IGNORECASE)
ACCOUNT_FIELDS = {"sourceuser", "targetuser", "user", "subjectusername", "targetusername"}
HOST_FIELDS = {"computer", "hostname", "workstationname"}


def _domain_kind(domain: str) -> str:
    """"system" (kept as is), "named" (domain kept, account name pseudonymised) or "private"."""
    d = domain.strip().casefold()
    return "system" if d in _SYSTEM_DOMAINS else "named" if d in _NAMED_DOMAINS else "private"


def lookalike_accounts(event: dict[str, Any]) -> int:
    """Account fields whose private domain contains AUTHORI/AUTORI: substring filters
    of public rules match them in raw data, not once pseudonymised (more alerts)."""
    count = 0
    for key, value in event.items():
        if key.lower() in ACCOUNT_FIELDS and isinstance(value, str) and "\\" in value:
            domain = value.split("\\", 1)[0]
            count += _domain_kind(domain) == "private" and bool(_LOOKALIKE.search(domain))
    return count


def _whole(name: str) -> re.Pattern[str]:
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
        self._patterns: list[tuple[re.Pattern[str], str]] | None = None

    def token(self, kind: str, value: str) -> str:
        digest = hmac.new(self._key, f"{kind}:{value.strip().lower()}".encode(), hashlib.sha256)
        return f"{kind}-{digest.hexdigest()[:12]}"

    def key_id(self) -> str:
        """Short check value of the key, safe to print: equal ids mean equal keys, so
        every export of a campaign can be checked to share one key (stable tokens).
        The message has no ':' and cannot collide with a token's ``kind:value``."""
        return hmac.new(self._key, b"rulegate-key-id", hashlib.sha256).hexdigest()[:12]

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
                kind = _domain_kind(domain)
                if kind == "private":
                    self._add("dom", domain)
                if kind != "system":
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
            kind = _domain_kind(domain)
            if kind == "system":
                return value
            if kind == "named":
                return f"{domain}\\{self.token('user', name)}"
            return f"{self.token('dom', domain)}\\{self.token('user', name)}"
        return value if value.strip().lower() in _KEEP_NAMES else self.token("user", value)

    def host(self, value: str) -> str:
        return self.token("host", value.split(".", 1)[0])  # same token for WS01 and WS01.corp.example

    def _name_patterns(self) -> list[tuple[re.Pattern[str], str]]:
        if self._patterns is None:
            items = sorted(self._names.values(), key=lambda kv: len(kv[1]), reverse=True)
            self._patterns = [(_whole(name), self.host(name) if kind == "host" else self.token(kind, name))
                              for kind, name in items]
        return self._patterns

    def text(self, value: str) -> str:
        value = _PROFILE.sub(
            lambda m: (m.group(0) if m.group(2).lower() in _KEEP_PROFILES
                       else m.group(1) + self.token("user", m.group(2))),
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


def residual_identifiers(event: dict[str, Any]) -> list[str]:
    """Fields of a pseudonymised event that still hold an identifier, by shape.

    Independent of what was learned: host fields must be tokens, account fields a
    kept system account or tokens, and no account SID or user profile directory
    may remain anywhere. Returns field names only (never the values, which may be
    private), one per finding.
    """
    found = []
    for key, value in event.items():
        if not isinstance(value, str) or not value:
            continue
        k = key.lower()
        if k in HOST_FIELDS and not _TOKEN.fullmatch(value):
            found.append(f"{key}: host name")
        elif k in ACCOUNT_FIELDS and not _kept_or_token_account(value):
            found.append(f"{key}: account")
        if _ACCOUNT_SID.search(value):
            found.append(f"{key}: account SID")
        if any(m.group(2).lower() not in _KEEP_PROFILES and not _TOKEN.fullmatch(m.group(2))
               for m in _PROFILE.finditer(value)):
            found.append(f"{key}: profile directory")
    return found


def _kept_or_token_account(value: str) -> bool:
    if "\\" not in value:
        return value.strip().lower() in _KEEP_NAMES or bool(_TOKEN.fullmatch(value))
    domain, name = value.split("\\", 1)
    kind = _domain_kind(domain)
    if kind == "system":
        return True
    return bool(_TOKEN.fullmatch(name)) and (kind == "named" or bool(_TOKEN.fullmatch(domain)))


# --- export ----------------------------------------------------------------------

_BOMS = ((b"\xef\xbb\xbf", "utf-8"), (b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be"))


def read_key_file(path: str | Path) -> bytes:
    """Key bytes from a key file, without surrounding whitespace.

    A key written by PowerShell may carry a BOM and be UTF-16 (``Out-File`` in 5.1):
    the text is decoded first, so the same key text gives the same tokens whatever
    the file encoding.
    """
    raw = Path(path).read_bytes()
    for bom, encoding in _BOMS:
        if raw.startswith(bom):
            raw = raw[len(bom):].decode(encoding).encode("utf-8")
            break
    return raw.strip()


@dataclass
class ExportResult:
    path: Path
    count: int
    sha256: str
    hosts: dict[str, int]          # Computer as written (a token when pseudonymised) -> events
    first: dt.datetime | None      # earliest and latest event time (UtcTime, else TimeCreated)
    last: dt.datetime | None
    key_id: str | None             # None when not pseudonymised
    lookalike_accounts: int = 0    # accounts pseudonymised although their domain contains AUTHORI/AUTORI


def _output_path(src: Path, out: Path, pseudonymizer: Pseudonymizer | None, hosts: set[str]) -> Path:
    if out.is_dir():
        if pseudonymizer is None:
            raise ExportError("an output folder names the file after the host token, which needs "
                              "pseudonymisation; give an output file name instead")
        tokens = sorted({pseudonymizer.host(h) for h in hosts})
        if len(tokens) != 1:
            raise ExportError(f"{src} holds {len(tokens)} host names, so the output cannot be named after "
                              "one host; give an output file name instead")
        out = out / f"{tokens[0]}.jsonl"
    return out


def export(input_path: str | Path, output_path: str | Path, pseudonymizer: Pseudonymizer | None,
           *, overwrite: bool = False) -> ExportResult:
    """Write one JSON event per line and return what was written.

    ``output_path`` is a file, or an existing folder: the file is then named
    ``<host token>.jsonl`` (one host per export, pseudonymised only). An existing
    file is never replaced unless ``overwrite`` is set.

    With a pseudonymizer: pass 1 learns every private identifier of the file,
    pass 2 writes the pseudonymised events, pass 3 checks that no learned
    identifier remains. Nothing is written unless every pass succeeds.
    """
    src, out = Path(input_path), Path(output_path)
    if not out.is_dir() and out.exists() and not overwrite:
        raise ExportError(f"{out} already exists; pass --force to replace it")
    hosts: set[str] = set()
    if pseudonymizer is not None:
        for event in iter_xml_events(src):
            pseudonymizer.learn(event)
            if event.get("Computer"):
                hosts.add(event["Computer"])
    out = _output_path(src, out, pseudonymizer, hosts)
    if out.exists() and not overwrite:
        raise ExportError(f"{out} already exists; pass --force to replace it")
    if out.resolve() == src.resolve():
        raise ExportError("the output would replace the input XML")

    tmp = out.with_suffix(out.suffix + ".part")
    count = lookalikes = 0
    written: Counter[str] = Counter()
    first = last = None
    try:
        with tmp.open("w", encoding="utf-8", newline="\n") as fh:
            for original in iter_xml_events(src):
                when = event_time(original)
                if when is not None:
                    first = when if first is None else min(first, when)
                    last = when if last is None else max(last, when)
                event = original
                if pseudonymizer is not None:
                    lookalikes += lookalike_accounts(original)
                    event = pseudonymizer.event(original)
                if event.get("Computer"):
                    written[event["Computer"]] += 1
                fh.write(json.dumps(event, ensure_ascii=False) + "\n")
                count += 1
        if pseudonymizer is not None:
            leaked, residual = 0, Counter[str]()
            with tmp.open(encoding="utf-8") as fh:
                for line in fh:
                    # json.dumps doubles backslashes; check the decoded values, not the raw line.
                    decoded = json.loads(line)
                    leaked += pseudonymizer.leaks(" ".join(str(v) for v in decoded.values()))
                    residual.update(residual_identifiers(decoded))
            if leaked:
                raise ExportError(f"pseudonymised output still contains {leaked} private identifier(s); "
                                  "nothing was written")
            if residual:
                found = ", ".join(f"{what} ({n})" for what, n in sorted(residual.items()))
                raise ExportError(f"pseudonymised output still contains identifiers by shape: {found}; "
                                  "nothing was written")
        digest = sha256_file(tmp)
        tmp.replace(out)
    finally:
        if tmp.exists():
            tmp.unlink()
    return ExportResult(out, count, digest, dict(written), first, last,
                        pseudonymizer.key_id() if pseudonymizer is not None else None, lookalikes)
