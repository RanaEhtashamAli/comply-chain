"""
SIEMExporter — export ComplyChain events and scan results to SIEM formats.

Supported formats:
  - json   — Structured JSON (ELK / Datadog / Splunk HEC compatible)
  - cef    — Common Event Format (ArcSight, Splunk CIM)
  - leef   — Log Event Extended Format (IBM QRadar)

Syslog streaming uses stdlib logging.handlers.SysLogHandler (UDP/TCP).
No new dependencies — only stdlib json, socket, logging.

Usage:
    exporter = SIEMExporter()
    line = exporter.export_scan_result(scan_result, fmt="cef")
    exporter.stream_to_syslog("siem.corp.example.com", port=514)
"""

import json
import logging
import logging.handlers
import time
from datetime import datetime, timezone
from typing import Any, Optional

_VERSION = "3.0.0"
_VENDOR = "ComplyChain"
_PRODUCT = "ComplyChain"

_SEVERITY_MAP: dict[int, int] = {
    0: 0,
    10: 1,
    20: 2,
    30: 3,
    40: 4,
    50: 5,
    60: 6,
    70: 7,
    80: 8,
    90: 9,
    100: 10,
}


def _risk_to_cef_severity(risk_score: int) -> int:
    for threshold in sorted(_SEVERITY_MAP.keys(), reverse=True):
        if risk_score >= threshold:
            return _SEVERITY_MAP[threshold]
    return 0


def _ts_iso(ts: Optional[float] = None) -> str:
    dt = datetime.fromtimestamp(ts or time.time(), tz=timezone.utc)
    return dt.isoformat(timespec="seconds")


def _escape_cef(value: str) -> str:
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("=", "\\=")
        .replace("\n", " ")
    )


def _cef_key(name: str) -> str:
    """snake_case -> camelCase, the convention CEF/LEEF extension keys use."""
    head, *rest = name.split("_")
    return head + "".join(part.capitalize() for part in rest)


# Handled explicitly by the formatters; everything else is passed through so a
# new payload field is never silently dropped from a SIEM feed.
_HANDLED_KEYS = frozenset(
    {"event_type", "timestamp", "risk_score", "threat_flags", "fincen_compliance"}
)


def _extension_pairs(payload: dict[str, Any]) -> list:
    """
    Render the payload fields the formatters do not special-case.

    CEF and LEEF were written against the scan payload and emitted a fixed list
    of scan-shaped keys, so an assessment exported with no regulation_id, no
    overall_status and no non_compliant_controls — the three things that make
    the event actionable. Passing the remainder through generically means
    adding a payload field is enough to see it in the SIEM.
    """
    pairs = []
    for key, value in payload.items():
        if (
            key in _HANDLED_KEYS
            or value is None
            or value == ""
            or value == []
            or value == {}
        ):
            continue
        if key == "payload" and isinstance(value, dict):
            # Event detail nests one level down. risk_score is already lifted
            # to the top level and emitted as risk=, so skip the duplicate.
            for inner_key, inner_value in value.items():
                if inner_key == "risk_score":
                    continue
                if isinstance(inner_value, (str, int, float, bool)):
                    pairs.append((_cef_key(inner_key), inner_value))
            continue
        if isinstance(value, (list, tuple)):
            if all(isinstance(v, (str, int, float, bool)) for v in value):
                pairs.append((_cef_key(key), ",".join(str(v) for v in value)))
            continue
        if isinstance(value, (str, int, float, bool)):
            pairs.append((_cef_key(key), value))
    return pairs


class SIEMExporter:
    """Converts ComplyChain data structures to SIEM-compatible log lines."""

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def export_event(self, event: Any, fmt: str = "json") -> str:
        d = event.to_dict() if hasattr(event, "to_dict") else dict(event)
        detail = d.get("payload", {}) or {}
        # An event's risk lives inside its payload, one level below where the
        # formatters look. A threat_detected event carrying risk_score 85 was
        # exported as risk=0, severity 0, outcome "success" — a real alert
        # arriving at the SIEM indistinguishable from a routine one.
        risk = detail.get("risk_score", 0) if isinstance(detail, dict) else 0
        payload: dict[str, Any] = {
            "event_id": d.get("event_id", ""),
            "event_type": d.get("event_type", ""),
            "timestamp": d.get("timestamp", time.time()),
            "risk_score": risk,
            "payload": detail,
        }
        return self._dispatch(payload, fmt, name=d.get("event_type", "event"))

    def export_scan_result(self, scan_result: dict, fmt: str = "json") -> str:
        payload: dict[str, Any] = {
            "event_type": "scan_result",
            "timestamp": time.time(),
            "risk_score": scan_result.get("risk_score", 0),
            "threat_flags": scan_result.get("threat_flags", []),
            "fincen_compliance": scan_result.get("fincen_compliance", {}),
            "anomaly_score": scan_result.get("anomaly_score"),
        }
        return self._dispatch(payload, fmt, name="ThreatScan")

    def export_assessment(self, report: Any, fmt: str = "json") -> str:
        d = report.to_dict() if hasattr(report, "to_dict") else {}
        # Regulation reports score risk 0-1; scans score 0-100. The severity
        # map and the JSON level thresholds speak 0-100, so a 0.453 assessment
        # truncated to risk=0 at severity 0 — the SIEM saw a NON_COMPLIANT
        # result as the lowest-severity event it can record. Normalise here so
        # there is one scale downstream rather than two.
        try:
            risk = round(float(d.get("risk_score", 0) or 0) * 100, 1)
        except (TypeError, ValueError):
            risk = 0
        payload: dict[str, Any] = {
            "event_type": "compliance_assessment",
            "timestamp": time.time(),
            "regulation_id": d.get("regulation_id", ""),
            "overall_status": d.get("overall_status", ""),
            "risk_score": risk,
            "non_compliant_controls": [
                ctrl_id
                for ctrl_id, ctrl in d.get("controls", {}).items()
                if ctrl.get("status") == "NON_COMPLIANT"
            ],
        }
        return self._dispatch(payload, fmt, name="ComplianceAssessment")

    def stream_to_syslog(
        self,
        host: str,
        port: int = 514,
        protocol: str = "udp",
    ) -> None:
        """Attach a SysLogHandler to the root logger for SIEM streaming."""
        socktype = (
            __import__("socket").SOCK_DGRAM
            if protocol == "udp"
            else __import__("socket").SOCK_STREAM
        )
        handler = logging.handlers.SysLogHandler(
            address=(host, port), socktype=socktype
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        logging.getLogger("complychain").addHandler(handler)

    # ------------------------------------------------------------------
    # Format dispatchers
    # ------------------------------------------------------------------

    def _dispatch(self, payload: dict[str, Any], fmt: str, name: str) -> str:
        fmt = fmt.lower()
        if fmt == "json":
            return self._to_json(payload)
        if fmt == "cef":
            return self._to_cef(payload, name)
        if fmt == "leef":
            return self._to_leef(payload, name)
        raise ValueError(
            f"Unsupported SIEM format: '{fmt}'. Use 'json', 'cef', or 'leef'."
        )

    def _to_json(self, payload: dict[str, Any]) -> str:
        risk = payload.get("risk_score", 0) or 0
        # An explicit verdict beats a guess from a risk number: a
        # NON_COMPLIANT assessment scoring 45 is a failure regardless of where
        # that sits against a threshold tuned for transaction scans.
        status = str(payload.get("overall_status", "") or "").upper()
        if status:
            outcome = "success" if status == "COMPLIANT" else "failure"
        else:
            outcome = "failure" if risk >= 70 else "success"
        out: dict[str, Any] = {
            "@timestamp": _ts_iso(payload.get("timestamp")),
            "log": {
                "level": "warning" if risk >= 50 or outcome == "failure" else "info"
            },
            "event": {
                "action": payload.get("event_type", "unknown"),
                "outcome": outcome,
            },
            "complychain": payload,
        }
        return json.dumps(out, default=str)

    def _to_cef(self, payload: dict[str, Any], name: str) -> str:
        # round, not truncate: 49.7 is nearer severity 5 than severity 4.
        risk = int(round(float(payload.get("risk_score", 0) or 0)))
        severity = _risk_to_cef_severity(risk)
        event_type = _escape_cef(payload.get("event_type", "unknown"))
        ext_parts = [
            f"rt={_ts_iso(payload.get('timestamp'))}",
            f"risk={risk}",
        ]
        flags = payload.get("threat_flags", [])
        if flags:
            ext_parts.append(f"flags={_escape_cef(','.join(str(f) for f in flags))}")
        fincen = payload.get("fincen_compliance", {})
        if fincen.get("sar_required"):
            ext_parts.append("sarRequired=true")
        if fincen.get("ctr_required"):
            ext_parts.append("ctrRequired=true")
        for key, value in _extension_pairs(payload):
            ext_parts.append(f"{key}={_escape_cef(value)}")
        ext = " ".join(ext_parts)
        return (
            f"CEF:0|{_VENDOR}|{_PRODUCT}|{_VERSION}|{event_type}|"
            f"{_escape_cef(name)}|{severity}|{ext}"
        )

    def _to_leef(self, payload: dict[str, Any], name: str) -> str:
        risk = int(round(float(payload.get("risk_score", 0) or 0)))
        flags = payload.get("threat_flags", [])
        ts = _ts_iso(payload.get("timestamp"))
        attrs = [
            f"devTime={ts}",
            f"sev={_risk_to_cef_severity(risk)}",
            f"eventType={payload.get('event_type', 'unknown')}",
            f"risk={risk}",
        ]
        # Only when there are flags: an empty flags= told a QRadar rule that
        # the scan came back clean, which is not the same as not being a scan.
        if flags:
            attrs.append(f"flags={','.join(str(f) for f in flags)}")
        fincen = payload.get("fincen_compliance", {})
        if fincen.get("sar_required"):
            attrs.append("sarRequired=true")
        if fincen.get("ctr_required"):
            attrs.append("ctrRequired=true")
        for key, value in _extension_pairs(payload):
            # Tab separates attributes in LEEF, so it cannot appear in a value.
            attrs.append(f"{key}={str(value).replace(chr(9), ' ')}")
        attrs_str = "\t".join(attrs)
        return f"LEEF:2.0|{_VENDOR}|{_PRODUCT}|{_VERSION}|{name}|\t{attrs_str}"
