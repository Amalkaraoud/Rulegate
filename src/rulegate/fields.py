"""Static checks on a Sigma rule before it is run: log source support and field names.

Why: the SQLite engine adds an all-NULL column for any field the data lacks, so a
misspelt field (``SourceImagee``) silently turns a condition into "never true", or a
negated filter into "always true". RuleGate therefore validates every field a rule
references against the documented schema of its log source *before* measuring, and
reports an unknown field as an ERROR, never as a lower recall.

The schemas below are the Sysmon event fields documented by Microsoft Sysinternals
(Sysmon v15 schema) for the event types RuleGate supports, plus the event envelope
fields every normalised event carries. Extra fields can be allowed per project in
``rulegate.yaml`` (``fields.extra``), which is how a team documents a custom field
instead of silencing the check.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"

ENVELOPE_FIELDS = ("EventID", "Channel", "Computer", "EventRecordID", "Provider_Name", "TimeCreated")

# (product, category) -> (Sysmon EventID, documented EventData fields)
SYSMON_SCHEMAS: dict[tuple[str, str], tuple[int, tuple[str, ...]]] = {
    ("windows", "process_creation"): (1, (
        "RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "FileVersion", "Description",
        "Product", "Company", "OriginalFileName", "CommandLine", "CurrentDirectory", "User",
        "LogonGuid", "LogonId", "TerminalSessionId", "IntegrityLevel", "Hashes",
        "ParentProcessGuid", "ParentProcessId", "ParentImage", "ParentCommandLine", "ParentUser",
    )),
    ("windows", "network_connection"): (3, (
        "RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "User", "Protocol", "Initiated",
        "SourceIsIpv6", "SourceIp", "SourceHostname", "SourcePort", "SourcePortName",
        "DestinationIsIpv6", "DestinationIp", "DestinationHostname", "DestinationPort",
        "DestinationPortName",
    )),
    ("windows", "image_load"): (7, (
        "RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "ImageLoaded", "FileVersion",
        "Description", "Product", "Company", "OriginalFileName", "Hashes", "Signed", "Signature",
        "SignatureStatus", "User",
    )),
    ("windows", "create_remote_thread"): (8, (
        "RuleName", "UtcTime", "SourceProcessGuid", "SourceProcessId", "SourceImage",
        "TargetProcessGuid", "TargetProcessId", "TargetImage", "NewThreadId", "StartAddress",
        "StartModule", "StartFunction", "SourceUser", "TargetUser",
    )),
    ("windows", "process_access"): (10, (
        "RuleName", "UtcTime", "SourceProcessGUID", "SourceProcessId", "SourceThreadId",
        "SourceImage", "TargetProcessGUID", "TargetProcessId", "TargetImage", "GrantedAccess",
        "CallTrace", "SourceUser", "TargetUser",
    )),
    ("windows", "file_event"): (11, (
        "RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "TargetFilename",
        "CreationUtcTime", "User",
    )),
}


class RuleCheckError(Exception):
    """The rule cannot be evaluated faithfully (ERROR verdict)."""


@dataclass
class FieldReport:
    logsource: dict[str, Any]
    event_id: int | None
    fields: list[str] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)
    case_mismatch: list[dict[str, str]] = field(default_factory=list)
    keyword_detections: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors

    def as_dict(self) -> dict[str, Any]:
        return {
            "logsource": self.logsource, "event_id": self.event_id, "fields": self.fields,
            "unknown": self.unknown, "case_mismatch": self.case_mismatch,
            "keyword_detections": self.keyword_detections, "errors": self.errors, "ok": self.ok,
        }


def _items(detection: SigmaDetection | SigmaDetectionItem) -> Iterator[SigmaDetectionItem]:
    if isinstance(detection, SigmaDetectionItem):
        yield detection
        return
    for item in detection.detection_items:
        yield from _items(item)


def detection_items(rule: SigmaRule) -> Iterator[tuple[str, SigmaDetectionItem]]:
    """(detection name, item) for every leaf detection item of the rule."""
    for name, detection in rule.detection.detections.items():
        for item in _items(detection):
            yield name, item


def schema_for(rule: SigmaRule) -> tuple[int, tuple[str, ...]] | None:
    ls = rule.logsource
    product = (ls.product or "").lower()
    category = (ls.category or "").lower()
    service = (ls.service or "").lower()
    if service and service != "sysmon":
        return None
    return SYSMON_SCHEMAS.get((product, category))


def check_rule_fields(rule: SigmaRule, extra_fields: Iterable[str] = ()) -> FieldReport:
    """Validate the log source and every field name the rule references."""
    ls = rule.logsource
    logsource = {k: v for k, v in (("product", ls.product), ("category", ls.category),
                                    ("service", ls.service)) if v}
    schema = schema_for(rule)
    report = FieldReport(logsource=logsource, event_id=schema[0] if schema else None)
    if schema is None:
        report.errors.append(
            "unsupported log source " + ", ".join(f"{k}={v}" for k, v in logsource.items())
            + f"; supported: {', '.join(c for _, c in sorted(SYSMON_SCHEMAS))} (product windows, Sysmon)"
        )
        return report
    allowed = {*ENVELOPE_FIELDS, *schema[1], *extra_fields}
    by_lower = {name.lower(): name for name in allowed}
    seen: list[str] = []
    for name, item in detection_items(rule):
        if item.field is None:
            if name not in report.keyword_detections:
                report.keyword_detections.append(name)
            continue
        if item.field not in seen:
            seen.append(item.field)
    report.fields = seen
    for f in seen:
        if f in allowed:
            continue
        canonical = by_lower.get(f.lower())
        if canonical is not None:
            report.case_mismatch.append({"field": f, "schema": canonical})
        else:
            report.unknown.append(f)
    if report.unknown:
        report.errors.append(
            "unknown field(s) " + ", ".join(report.unknown)
            + f" for {logsource.get('category')}; a misspelt field would silently never match "
            "(add real custom fields under fields.extra in rulegate.yaml)"
        )
    if report.keyword_detections:
        report.errors.append(
            "keyword (field-less) detection(s) " + ", ".join(report.keyword_detections)
            + " are not supported by the SQLite engine"
        )
    return report
