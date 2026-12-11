"""
Route tests for the last tranche of previously-unexposed library surface: MFA,
the three detectors, SIEM export, event delivery, rule execution, risk trend,
transaction-level GLBA checks, retention enforcement and the section-B fill-ins.
"""

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from complychain.api import create_app  # noqa: E402

RULES_YAML = (
    'rules:\n  - name: hv\n    condition: "amount > 10000"\n    severity: HIGH\n'
)


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("COMPLYCHAIN_STATE_DIR", str(tmp_path))
    for var, sub in {
        "COMPLYCHAIN_AUDIT_DIR": "audit",
        "COMPLYCHAIN_KEY_DIR": "keys",
        "COMPLYCHAIN_ASSESSMENT_DIR": "assessments",
        "COMPLYCHAIN_VENDOR_DIR": "vendors",
        "COMPLYCHAIN_TRAINING_DIR": "training",
        "COMPLYCHAIN_CHANGE_LOG_DIR": "changes",
        "COMPLYCHAIN_AML_DIR": "aml",
        "COMPLYCHAIN_MANAGED_DATA_DIR": "managed",
        "COMPLYCHAIN_MFA_DIR": "mfa",
    }.items():
        monkeypatch.setenv(var, str(tmp_path / sub))

    # These modules hold process-global state: singleton detectors, the AML
    # graph, and emitters subscribed to a process-global event bus. Without
    # resetting them a test inherits the previous test's subscribers, which is
    # how a bus assertion can pass or fail depending on test order.
    import complychain.api.routes.aml as aml_routes
    import complychain.api.routes.detection as det_routes
    import complychain.api.routes.integrations as integ_routes

    aml_routes._graph = None
    det_routes._velocity = None
    det_routes._drift = None
    det_routes._ENSEMBLE["detector"] = None

    for emitter in list(integ_routes._emitters.values()):
        try:
            emitter.stop()
        except Exception:
            pass
    integ_routes._emitters.clear()

    yield TestClient(create_app(), raise_server_exceptions=False)

    for emitter in list(integ_routes._emitters.values()):
        try:
            emitter.stop()
        except Exception:
            pass
    integ_routes._emitters.clear()


# --- A1 MFA -----------------------------------------------------------------


def test_mfa_enrol_status_and_disable(client):
    res = client.post("/mfa/enroll", json={"user_id": "alice"}).json()
    assert res["secret"] and res["provisioning_uri"]

    status = client.get("/mfa/users/alice").json()
    assert status["enrolled"] is True
    # The secret must never be readable after enrolment.
    assert "secret" not in status["status"]

    assert client.delete("/mfa/users/alice").status_code == 200
    assert client.get("/mfa/users/alice").json()["enrolled"] is False


def test_disabling_an_unenrolled_user_is_404(client):
    assert client.delete("/mfa/users/nobody").status_code == 404


def test_mfa_rejects_a_wrong_code(client):
    client.post("/mfa/enroll", json={"user_id": "bob"})
    assert (
        client.post("/mfa/verify", json={"user_id": "bob", "code": "000000"}).json()[
            "valid"
        ]
        is False
    )


# --- A2 detection -----------------------------------------------------------


def test_velocity_observes_and_scores(client):
    for _ in range(5):
        client.post(
            "/detection/velocity/observe", json={"entity_id": "e1", "amount": 9000}
        )
    body = client.get("/detection/velocity/e1").json()
    assert body["score"] > 0
    assert body["summary"]["count"] == 5


def test_velocity_reset(client):
    client.post("/detection/velocity/observe", json={"entity_id": "e2", "amount": 100})
    client.delete("/detection/velocity/e2")
    assert client.get("/detection/velocity/e2").json()["summary"]["count"] == 0


def test_drift_status_and_reset(client):
    assert client.get("/detection/drift").json()["drift_detected"] is False
    assert client.delete("/detection/drift").status_code == 200


def test_ensemble_requires_fitting_before_prediction(client):
    assert (
        client.post(
            "/detection/ensemble/predict", json={"tx_data": {"amount": 1}}
        ).status_code
        == 400
    )


def test_ensemble_fit_then_predict(client):
    txs = [{"amount": 100 + i, "timestamp": 1754400000 + i} for i in range(30)]
    assert (
        client.post("/detection/ensemble/fit", json={"transactions": txs}).json()[
            "fitted"
        ]
        is True
    )
    body = client.post(
        "/detection/ensemble/predict", json={"tx_data": {"amount": 90000}}
    ).json()
    assert "anomalous" in body and "score" in body


def test_ensemble_fit_rejects_empty(client):
    assert (
        client.post("/detection/ensemble/fit", json={"transactions": []}).status_code
        == 400
    )


def test_scan_feeds_the_velocity_detector(client):
    client.post("/scan", json={"tx_data": {"amount": 5000, "sender": "feeder-1"}})
    assert client.get("/detection/velocity/feeder-1").json()["summary"]["count"] >= 1


# --- A3 SIEM ----------------------------------------------------------------


def test_siem_export_scan_in_each_format(client):
    for fmt in ("cef", "leef", "json"):
        res = client.post(
            "/siem/export/scan",
            json={"scan_result": {"risk_score": 55, "threat_flags": ["X"]}, "fmt": fmt},
        )
        assert res.status_code == 200 and res.text


def test_siem_rejects_unknown_format(client):
    assert (
        client.post(
            "/siem/export/scan", json={"scan_result": {}, "fmt": "xml"}
        ).status_code
        == 400
    )


def test_siem_syslog_rejects_bad_protocol(client):
    assert (
        client.post(
            "/siem/syslog", json={"host": "localhost", "protocol": "carrier-pigeon"}
        ).status_code
        == 400
    )


# --- A4 events --------------------------------------------------------------


def test_subscribers_round_trip_without_leaking_the_secret(client):
    body = client.put(
        "/events/subscribers",
        json={
            "webhook_urls": ["https://example.test/hook"],
            "webhook_secret": "s3cret",
        },
    ).json()
    assert body["webhook_urls"] == ["https://example.test/hook"]
    assert body["webhook_secret_set"] is True
    assert "s3cret" not in str(body)


def test_registering_a_subscriber_attaches_it_to_the_bus(client):
    before = client.post("/events/test", json={"event_type": "threat_detected"}).json()
    client.put(
        "/events/subscribers", json={"webhook_urls": ["https://example.test/hook"]}
    )
    after = client.post("/events/test", json={"event_type": "threat_detected"}).json()
    assert after["handlers_invoked"] > before["handlers_invoked"]


def test_unknown_event_type_is_rejected(client):
    assert (
        client.post("/events/test", json={"event_type": "not_a_thing"}).status_code
        == 400
    )


def test_bus_reports_subscriber_counts(client):
    client.put(
        "/events/subscribers", json={"webhook_urls": ["https://example.test/hook"]}
    )
    body = client.get("/events/bus").json()
    assert body["total_subscribers"] > 0
    assert "webhook" in body["active_emitters"]


# --- A5 rules ---------------------------------------------------------------


def test_rules_store_and_evaluate(client):
    assert (
        client.put("/rules", json={"yaml_content": RULES_YAML}).json()["rule_count"]
        == 1
    )
    assert client.get("/rules").json()["stored"] is True

    body = client.post("/rules/evaluate", json={"tx_data": {"amount": 50000}}).json()
    assert body["result"] is not None


def test_invalid_rules_are_not_stored(client):
    assert (
        client.put(
            "/rules",
            json={"yaml_content": 'rules:\n  - name: x\n    condition: "amount >"\n'},
        ).status_code
        == 400
    )
    assert client.get("/rules").json()["stored"] is False


def test_evaluate_without_a_stored_rule_set_is_rejected(client):
    assert (
        client.post("/rules/evaluate", json={"tx_data": {"amount": 1}}).status_code
        == 400
    )


def test_scan_applies_the_stored_rule_set(client):
    client.put("/rules", json={"yaml_content": RULES_YAML})
    body = client.post("/scan", json={"tx_data": {"amount": 50000}}).json()
    assert "rules" in body, "a stored rule set should be evaluated during a scan"


# --- A6 trend ---------------------------------------------------------------


def test_risk_trend(client):
    profile = {
        "name": "Trend Co",
        "jurisdiction": "US",
        "entity_type": "fintech",
        "processes_card_payments": False,
        "eu_nexus": False,
        "employee_count": 1,
        "hipaa_covered_entity": False,
    }
    client.post("/regulations/assess", json=profile)
    client.post("/regulations/assess", json=profile)
    body = client.get("/regulations/glba/trend").json()
    assert len(body["points"]) >= 2
    assert body["latest_risk"] is not None


# --- A7 / A8 / A9 + B -------------------------------------------------------


def test_transaction_check(client):
    body = client.post(
        "/compliance/transaction-check",
        json={"amount": 15000, "transaction_type": "wire"},
    ).json()
    assert "compliant" in body and "thresholds_exceeded" in body


def test_compliance_matrix_is_assessed_not_pending(client):
    body = client.get("/compliance/matrix").json()
    statuses = {c["status"] for c in body["controls"].values()}
    assert statuses != {"PENDING"}, "matrix must run an assessment first"


def test_retention_defaults_to_dry_run_and_guards_live_runs(client, tmp_path):
    root = tmp_path / "managed"
    root.mkdir(parents=True, exist_ok=True)
    (root / "old.txt").write_text("data")

    dry = client.post(
        "/compliance/data-disposal/enforce-retention",
        json={"max_age_days": 0, "dry_run": True},
    ).json()
    assert dry["dry_run"] is True
    assert (root / "old.txt").exists(), "a dry run must not delete anything"

    assert (
        client.post(
            "/compliance/data-disposal/enforce-retention",
            json={"max_age_days": 0, "dry_run": False},
        ).status_code
        == 400
    )
    assert (root / "old.txt").exists()


def test_retention_cannot_escape_the_sandbox(client):
    assert (
        client.post(
            "/compliance/data-disposal/enforce-retention",
            json={"subpath": "../..", "max_age_days": 0, "dry_run": True},
        ).status_code
        == 400
    )


def test_fincen_check(client):
    body = client.post("/scan/fincen-check", json={"tx_data": {"amount": 15000}}).json()
    assert "ctr_required" in body and "sar_required" in body


def test_available_algorithms_reports_what_actually_resolves(client):
    body = client.get("/keys/algorithms").json()
    assert body["algorithms"], "should list the library's algorithms"
    for entry in body["algorithms"]:
        assert "effective_algorithm" in entry and "usable_as_requested" in entry
    assert all(a in [e["name"] for e in body["algorithms"]] for a in body["usable"])


def test_needs_rotation(client):
    assert "needs_rotation" in client.get("/key-rotation/needs-rotation").json()


def test_audit_coverage(client):
    body = client.get("/audit/coverage").json()
    assert "coverage" in body and "merkle_root" in body


def test_change_convenience_recorders(client):
    assert (
        client.post(
            "/compliance/changes/config",
            json={"key": "tls", "before": False, "after": True, "changed_by": "jo"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/compliance/changes/key-rotation",
            json={"algorithm": "ML-DSA-65", "changed_by": "jo"},
        ).status_code
        == 200
    )
    assert len(client.get("/compliance/changes").json()) == 2


# --- CORS ------------------------------------------------------------------


def test_cors_allows_every_verb_the_api_serves():
    """
    A verb the API serves but CORS does not allow fails the browser's preflight
    and never reaches the server, leaving no trace to debug. PUT was missing,
    which silently broke saving rules and event subscribers from the UI.
    """
    import ast
    import pathlib

    routes_dir = pathlib.Path("complychain/api/routes")
    verbs = set()
    for f in routes_dir.glob("*.py"):
        for node in ast.walk(ast.parse(f.read_text())):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in {"get", "post", "put", "delete", "patch"}:
                    verbs.add(node.func.attr.upper())

    app_src = (pathlib.Path("complychain/api/app.py")).read_text()
    allowed_line = next(
        line for line in app_src.splitlines() if "allow_methods=" in line
    )
    missing = sorted(v for v in verbs if v not in allowed_line)
    assert not missing, f"CORS allow_methods is missing verbs the API serves: {missing}"


# --- Final five: library capability with no API path -------------------------


def test_glba_section_mapping_is_exposed(client):
    body = client.get("/compliance/glba/sections").json()
    assert body["count"] == 13
    assert body["sections"]["multi_factor_auth"] == "§314.4(c)(5)"
    # A false here means this build's requirements table has drifted from the
    # thirteen sections the rule defines.
    assert body["requirements_table_complete"] is True


def test_compliance_check_renders_text(client):
    res = client.post(
        "/compliance/check", json={"institution_name": "Text Bank", "fmt": "text"}
    )
    assert res.status_code == 200
    assert res.headers["content-type"].startswith("text/plain")
    assert "GLBA Compliance Report" in res.text
    assert "Text Bank" in res.text
    assert "§314.4" in res.text


def test_compliance_check_rejects_an_unknown_format(client):
    assert client.post("/compliance/check", json={"fmt": "yaml"}).status_code == 400


def test_compliance_check_still_defaults_to_json(client):
    body = client.post("/compliance/check", json={}).json()
    assert len(body["controls"]) == 13


def test_monitor_status_reports_whether_the_scheduler_is_alive(client):
    pytest.importorskip("apscheduler")
    body = client.get("/monitor/status").json()
    assert body["running"] is True
    assert body["job_count"] == 0
    assert body["jobs_ever_run"] == 0
    assert body["last_run"] is None


def test_employee_summary_separates_assigned_progress_from_compliance(client):
    """
    compliance_pct measures progress through assignments. Completing one
    assigned course scored 100% while four required courses were never
    assigned, so the page reported a compliant-looking number for someone who
    was not compliant.
    """
    from complychain.compliance.training import REQUIRED_COURSES

    client.post(
        "/compliance/training/assign",
        json={
            "employee_id": "emp-1",
            "course_id": REQUIRED_COURSES[0],
        },
    )
    client.post(
        "/compliance/training/complete",
        json={
            "employee_id": "emp-1",
            "course_id": REQUIRED_COURSES[0],
        },
    )

    body = client.get("/compliance/training/employees/emp-1").json()
    assert body["compliance_pct"] == 100.0, "one of one assigned course is complete"
    assert body["is_compliant"] is False, "four required courses were never assigned"
    assert body["required_completed"] == 1
    assert body["required_total"] == len(REQUIRED_COURSES)
    assert body["required_pct"] == 20.0
    assert body["required_courses"] == list(REQUIRED_COURSES)


def test_employee_becomes_compliant_after_all_required_courses(client):
    from complychain.compliance.training import REQUIRED_COURSES

    # No course_id means "assign the whole required curriculum".
    client.post("/compliance/training/assign", json={"employee_id": "emp-2"})
    for course in REQUIRED_COURSES:
        client.post(
            "/compliance/training/complete",
            json={
                "employee_id": "emp-2",
                "course_id": course,
            },
        )
    body = client.get("/compliance/training/employees/emp-2").json()
    assert body["is_compliant"] is True
    assert body["required_pct"] == 100.0


def test_rules_report_which_rules_score_nothing(client):
    """
    risk_weight defaults to 0 and severity is metadata, so a rule written with
    only a severity matches and adds nothing. added_risk of 0 is the only
    symptom otherwise.
    """
    weightless = (
        'rules:\n  - name: no_weight\n    condition: "amount > 1"\n    severity: HIGH\n'
    )
    body = client.put("/rules", json={"yaml_content": weightless}).json()
    assert body["zero_weight_rules"] == ["no_weight"]
    assert client.get("/rules").json()["zero_weight_rules"] == ["no_weight"]

    weighted = (
        'rules:\n  - name: scored\n    condition: "amount > 1"\n'
        "    risk_weight: 40\n    severity: HIGH\n"
    )
    assert (
        client.put("/rules", json={"yaml_content": weighted}).json()[
            "zero_weight_rules"
        ]
        == []
    )


def test_a_weighted_rule_actually_moves_the_score(client):
    client.put(
        "/rules",
        json={
            "yaml_content": 'rules:\n  - name: scored\n    condition: "amount > 1"\n'
            "    risk_weight: 40\n    flag: SCORED\n    severity: HIGH\n",
        },
    )
    result = client.post("/rules/evaluate", json={"tx_data": {"amount": 5000}}).json()[
        "result"
    ]
    assert result["added_risk"] == 40
    assert "SCORED" in result["extra_flags"]
