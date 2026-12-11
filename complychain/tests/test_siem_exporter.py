"""Tests for SIEMExporter."""

import json

import pytest

from complychain.export.siem import SIEMExporter, _risk_to_cef_severity

_SCAN_RESULT = {
    "risk_score": 80,
    "threat_flags": ["HIGH_VALUE_TRANSACTION", "CROSS_BORDER_TRANSFER"],
    "fincen_compliance": {"ctr_required": True, "sar_required": True},
    "anomaly_score": 0.9,
}


def test_export_scan_result_json():
    exp = SIEMExporter()
    line = exp.export_scan_result(_SCAN_RESULT, fmt="json")
    d = json.loads(line)
    assert "@timestamp" in d
    assert "complychain" in d


def test_json_has_event_action():
    line = SIEMExporter().export_scan_result(_SCAN_RESULT, fmt="json")
    d = json.loads(line)
    assert d["event"]["action"] == "scan_result"


def test_json_high_risk_outcome_failure():
    result = {**_SCAN_RESULT, "risk_score": 75}
    line = SIEMExporter().export_scan_result(result, fmt="json")
    d = json.loads(line)
    assert d["event"]["outcome"] == "failure"


def test_json_low_risk_outcome_success():
    result = {**_SCAN_RESULT, "risk_score": 20}
    line = SIEMExporter().export_scan_result(result, fmt="json")
    d = json.loads(line)
    assert d["event"]["outcome"] == "success"


def test_export_scan_result_cef():
    line = SIEMExporter().export_scan_result(_SCAN_RESULT, fmt="cef")
    assert line.startswith("CEF:0|")
    assert "ComplyChain" in line


def test_cef_contains_risk():
    line = SIEMExporter().export_scan_result(_SCAN_RESULT, fmt="cef")
    assert "risk=80" in line


def test_cef_contains_flags():
    line = SIEMExporter().export_scan_result(_SCAN_RESULT, fmt="cef")
    assert "HIGH_VALUE_TRANSACTION" in line


def test_cef_contains_sar_required():
    line = SIEMExporter().export_scan_result(_SCAN_RESULT, fmt="cef")
    assert "sarRequired=true" in line


def test_cef_contains_ctr_required():
    line = SIEMExporter().export_scan_result(_SCAN_RESULT, fmt="cef")
    assert "ctrRequired=true" in line


def test_export_scan_result_leef():
    line = SIEMExporter().export_scan_result(_SCAN_RESULT, fmt="leef")
    assert line.startswith("LEEF:2.0|")


def test_leef_contains_risk():
    line = SIEMExporter().export_scan_result(_SCAN_RESULT, fmt="leef")
    assert "risk=80" in line


def test_unsupported_format_raises():
    with pytest.raises(ValueError, match="Unsupported SIEM format"):
        SIEMExporter().export_scan_result(_SCAN_RESULT, fmt="splunk_hec")


def test_export_event_json():
    from complychain.events import Event, EventType

    event = Event(EventType.THREAT_DETECTED, {"risk_score": 90})
    line = SIEMExporter().export_event(event, fmt="json")
    d = json.loads(line)
    assert "complychain" in d


def test_export_event_cef():
    from complychain.events import Event, EventType

    event = Event(EventType.THREAT_DETECTED, {"risk_score": 0})
    line = SIEMExporter().export_event(event, fmt="cef")
    assert "CEF:0|" in line


def test_event_risk_is_read_from_the_payload():
    """
    An event carries its risk inside payload, a level below where the
    formatters look, so a high-risk event exported at risk=0 severity=0.
    """
    from complychain.events import Event, EventType

    event = Event(EventType.THREAT_DETECTED, {"risk_score": 85})

    cef = SIEMExporter().export_event(event, fmt="cef")
    assert "risk=85" in cef
    assert int(cef.split("|")[6]) >= 8

    leef = SIEMExporter().export_event(event, fmt="leef")
    assert "risk=85" in leef and "sev=8" in leef

    doc = json.loads(SIEMExporter().export_event(event, fmt="json"))
    assert doc["event"]["outcome"] == "failure"


def test_event_detail_survives_cef_export():
    from complychain.events import Event, EventType

    event = Event(EventType.THREAT_DETECTED, {"risk_score": 85, "source": "ui"})
    line = SIEMExporter().export_event(event, fmt="cef")
    assert "source=ui" in line
    assert "eventId=" in line


def _glba_report():
    from complychain.regulations import GLBARegulation, InstitutionProfile

    return GLBARegulation().assess(InstitutionProfile(name="Test Bank"))


def test_export_assessment_json():
    line = SIEMExporter().export_assessment(_glba_report(), fmt="json")
    d = json.loads(line)
    assert d["complychain"]["event_type"] == "compliance_assessment"


def test_export_assessment_cef():
    line = SIEMExporter().export_assessment(_glba_report(), fmt="cef")
    assert "CEF:0|" in line


def test_assessment_risk_is_rescaled_to_the_severity_scale():
    """
    Reports score risk 0-1, scans score 0-100. int(0.453) is 0, so a
    NON_COMPLIANT assessment reached the SIEM as the lowest severity there is.
    """
    report = _glba_report()
    assert 0.0 < report.risk_score <= 1.0, "guards the assumption this rescaling makes"

    line = SIEMExporter().export_assessment(report, fmt="cef")
    risk = int(line.split("risk=")[1].split(" ")[0])
    assert risk == round(report.risk_score * 100)
    assert int(line.split("|")[6]) == _risk_to_cef_severity(risk)


def test_assessment_verdict_and_failing_controls_reach_cef():
    line = SIEMExporter().export_assessment(_glba_report(), fmt="cef")
    assert "overallStatus=NON_COMPLIANT" in line
    assert "regulationId=glba" in line
    assert "nonCompliantControls=" in line


def test_assessment_verdict_and_failing_controls_reach_leef():
    line = SIEMExporter().export_assessment(_glba_report(), fmt="leef")
    assert "overallStatus=NON_COMPLIANT" in line
    assert "regulationId=glba" in line


def test_non_compliant_assessment_is_a_failure_in_json():
    """
    Outcome came from a risk threshold tuned for 0-100 scans, so a failed
    assessment scoring 0.45 was reported to the SIEM as a success.
    """
    doc = json.loads(SIEMExporter().export_assessment(_glba_report(), fmt="json"))
    assert doc["complychain"]["overall_status"] == "NON_COMPLIANT"
    assert doc["event"]["outcome"] == "failure"
    assert doc["log"]["level"] == "warning"


def test_compliant_assessment_is_a_success_in_json():
    from complychain.regulations.base import ComplianceStatus

    class _Report:
        def to_dict(self):
            return {
                "regulation_id": "glba",
                "overall_status": ComplianceStatus.COMPLIANT.value,
                "risk_score": 0.0,
                "controls": {},
            }

    doc = json.loads(SIEMExporter().export_assessment(_Report(), fmt="json"))
    assert doc["event"]["outcome"] == "success"


def test_leef_omits_flags_when_there_are_none():
    """An empty flags= reads as 'scanned, nothing found' to a QRadar rule."""
    from complychain.events import Event, EventType

    line = SIEMExporter().export_event(Event(EventType.KEY_ROTATED, {}), fmt="leef")
    assert "flags=" not in line


def test_scan_anomaly_score_is_not_dropped():
    line = SIEMExporter().export_scan_result(_SCAN_RESULT, fmt="cef")
    assert "anomalyScore=0.9" in line


def test_zero_risk_cef_severity_zero():
    result = {
        **_SCAN_RESULT,
        "risk_score": 0,
        "threat_flags": [],
        "fincen_compliance": {},
    }
    line = SIEMExporter().export_scan_result(result, fmt="cef")
    # severity field is the 7th pipe-separated field
    parts = line.split("|")
    assert parts[6] == "0"


def test_high_risk_cef_severity_high():
    result = {**_SCAN_RESULT, "risk_score": 90, "fincen_compliance": {}}
    line = SIEMExporter().export_scan_result(result, fmt="cef")
    parts = line.split("|")
    assert int(parts[6]) >= 8
