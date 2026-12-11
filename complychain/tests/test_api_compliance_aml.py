"""
Route tests for the compliance-programme and AML endpoints.

The underlying managers are already covered by test_vendor_management.py and
test_glba_controls.py, so these target what is new: the HTTP contracts, the
sandbox as enforced through the API, and the AML graph's ability to survive a
process restart.
"""

import pytest

fastapi = pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from complychain.api import create_app  # noqa: E402


@pytest.fixture
def client(tmp_path, monkeypatch):
    for var, sub in {
        "COMPLYCHAIN_AUDIT_DIR": "audit",
        "COMPLYCHAIN_KEY_DIR": "keys",
        "COMPLYCHAIN_ASSESSMENT_DIR": "assessments",
        "COMPLYCHAIN_VENDOR_DIR": "vendors",
        "COMPLYCHAIN_TRAINING_DIR": "training",
        "COMPLYCHAIN_CHANGE_LOG_DIR": "changes",
        "COMPLYCHAIN_AML_DIR": "aml",
        "COMPLYCHAIN_MANAGED_DATA_DIR": "managed",
    }.items():
        monkeypatch.setenv(var, str(tmp_path / sub))

    # The AML graph is a module-level singleton; clear it so each test starts
    # from the store rather than inheriting another test's in-memory graph.
    import complychain.api.routes.aml as aml_routes

    aml_routes._graph = None

    return TestClient(create_app(), raise_server_exceptions=False)


# --- vendors ----------------------------------------------------------------


def test_vendor_lifecycle(client):
    vid = client.post(
        "/compliance/vendors",
        json={
            "name": "Acme Cloud",
            "service_type": "hosting",
            "contact_email": "ops@acme.test",
            "risk_level": "high",
        },
    ).json()["vendor_id"]

    assert (
        client.post(
            f"/compliance/vendors/{vid}/assess",
            json={
                "risk_level": "medium",
                "findings": ["SOC 2 report supplied"],
                "assessor": "jo",
            },
        ).status_code
        == 200
    )

    assert (
        client.post(
            f"/compliance/vendors/{vid}/contract",
            json={
                "requirements": ["breach notification within 24h"],
                "expiry_date": "2027-01-01",
            },
        ).status_code
        == 200
    )

    vendor = client.get(f"/compliance/vendors/{vid}").json()
    assert vendor["risk_level"] == "medium"
    assert vendor["contract_requirements"] == ["breach notification within 24h"]
    assert len(client.get("/compliance/vendors").json()) == 1


def test_unknown_vendor_is_404(client):
    assert client.get("/compliance/vendors/nope").status_code == 404
    assert (
        client.post(
            "/compliance/vendors/nope/assess", json={"risk_level": "low"}
        ).status_code
        == 404
    )


# --- training ---------------------------------------------------------------


def test_training_assign_all_and_complete(client):
    assigned = client.post(
        "/compliance/training/assign", json={"employee_id": "emp-1"}
    ).json()["assigned"]
    assert len(assigned) >= 1

    course = assigned[0]["course_id"]
    assert (
        client.post(
            "/compliance/training/complete",
            json={
                "employee_id": "emp-1",
                "course_id": course,
                "score": 91,
            },
        ).status_code
        == 200
    )

    summary = client.get("/compliance/training/employees/emp-1").json()
    assert summary["completed"] == 1
    assert summary["total_assigned"] == len(assigned)


def test_completing_an_unassigned_course_is_404(client):
    assert (
        client.post(
            "/compliance/training/complete",
            json={
                "employee_id": "ghost",
                "course_id": "nope",
            },
        ).status_code
        == 404
    )


# --- changes ----------------------------------------------------------------


def test_record_and_filter_changes(client):
    client.post(
        "/compliance/changes",
        json={
            "change_type": "config",
            "component": "api",
            "description": "enabled TLS",
            "changed_by": "jo",
        },
    )
    client.post(
        "/compliance/changes",
        json={
            "change_type": "deploy",
            "component": "frontend",
            "description": "released v2",
            "changed_by": "sam",
        },
    )
    assert len(client.get("/compliance/changes").json()) == 2
    only_api = client.get("/compliance/changes", params={"component": "api"}).json()
    assert len(only_api) == 1 and only_api[0]["component"] == "api"


# --- compliance check -------------------------------------------------------


def test_compliance_check_returns_a_real_assessment(client):
    body = client.post(
        "/compliance/check", json={"institution_name": "Probe Co"}
    ).json()
    assert body["institution_name"] == "Probe Co"
    assert len(body["controls"]) == 13
    # Enum and datetime must be serialised, not leaked as objects.
    assert isinstance(body["overall_status"], str)
    assert isinstance(body["report_date"], str)
    for control in body["controls"].values():
        assert isinstance(control["status"], str)


# --- sandbox, enforced over HTTP -------------------------------------------


def _managed_root(tmp_path):
    root = tmp_path / "managed"
    root.mkdir(parents=True, exist_ok=True)
    return root


def test_scan_is_confined_to_the_managed_root(client, tmp_path):
    root = _managed_root(tmp_path)
    (root / "customers.txt").write_text("SSN: 123-45-6789\n")

    ok = client.post("/compliance/data-inventory/scan", json={})
    assert ok.status_code == 200
    assert ok.json()["sensitive_files"] == 1

    assert (
        client.post(
            "/compliance/data-inventory/scan", json={"subpath": "../../etc"}
        ).status_code
        == 400
    )


def test_disposal_requires_the_typed_confirmation(client, tmp_path):
    root = _managed_root(tmp_path)
    target = root / "doomed.txt"
    target.write_text("data")

    refused = client.post(
        "/compliance/data-disposal/dispose",
        json={"subpath": "doomed.txt", "confirm": "yes"},
    )
    assert refused.status_code == 400
    assert target.exists(), "a refused disposal must not delete anything"

    ok = client.post(
        "/compliance/data-disposal/dispose",
        json={"subpath": "doomed.txt", "confirm": "DISPOSE"},
    )
    assert ok.status_code == 200
    assert not target.exists()


def test_disposal_cannot_escape_the_root(client, tmp_path):
    outside = tmp_path / "precious.txt"
    outside.write_text("do not shred me")
    _managed_root(tmp_path)

    assert (
        client.post(
            "/compliance/data-disposal/dispose",
            json={
                "subpath": "../precious.txt",
                "confirm": "DISPOSE",
            },
        ).status_code
        == 400
    )
    assert outside.exists()


def test_disposal_refuses_a_symlink(client, tmp_path):
    root = _managed_root(tmp_path)
    outside = tmp_path / "target.txt"
    outside.write_text("do not shred me")
    (root / "link.txt").symlink_to(outside)

    assert (
        client.post(
            "/compliance/data-disposal/dispose",
            json={
                "subpath": "link.txt",
                "confirm": "DISPOSE",
            },
        ).status_code
        == 400
    )
    assert outside.exists() and outside.read_text() == "do not shred me"


def test_disposal_refuses_a_directory(client, tmp_path):
    root = _managed_root(tmp_path)
    (root / "folder").mkdir()
    assert (
        client.post(
            "/compliance/data-disposal/dispose",
            json={
                "subpath": "folder",
                "confirm": "DISPOSE",
            },
        ).status_code
        == 400
    )


# --- AML --------------------------------------------------------------------


def test_structuring_and_fan_out_are_detected(client):
    txs = [
        {"sender": "acct-A", "receiver": f"acct-B{i}", "amount": 3000} for i in range(6)
    ]
    assert (
        client.post("/aml/transactions", json={"transactions": txs}).json()["added"]
        == 6
    )

    kinds = {p["pattern_type"] for p in client.get("/aml/patterns").json()["patterns"]}
    assert "STRUCTURING" in kinds  # 6 sub-$10k transfers totalling $18k
    assert "FAN_OUT" in kinds  # one originator, six distinct beneficiaries
    assert client.get("/aml/entities/acct-A/risk").json()["risk"] > 0


def test_graph_survives_a_process_restart(client):
    """
    The point of persisting edges. Dropping the singleton forces the next
    request to replay from disk — the same path taken after a container is
    replaced, which is how the state-durability bug was originally proven.
    """
    txs = [
        {"sender": "acct-X", "receiver": f"acct-Y{i}", "amount": 4000} for i in range(6)
    ]
    client.post("/aml/transactions", json={"transactions": txs})
    before = client.get("/aml/patterns").json()["pattern_count"]
    assert before > 0

    import complychain.api.routes.aml as aml_routes

    aml_routes._graph = None  # simulate the process going away

    after = client.get("/aml/patterns").json()["pattern_count"]
    assert after == before, "patterns must survive a restart, not silently reset"


def test_reset_clears_memory_and_disk_together(client):
    txs = [
        {"sender": "acct-Z", "receiver": f"acct-W{i}", "amount": 4000} for i in range(6)
    ]
    client.post("/aml/transactions", json={"transactions": txs})
    assert client.get("/aml/patterns").json()["pattern_count"] > 0

    assert client.delete("/aml/graph").status_code == 200
    assert client.get("/aml/patterns").json()["pattern_count"] == 0

    # And it stays cleared after a restart — pruning memory alone would let the
    # store resurrect everything on the next replay.
    import complychain.api.routes.aml as aml_routes

    aml_routes._graph = None
    assert client.get("/aml/patterns").json()["pattern_count"] == 0


def test_empty_transaction_batch_is_rejected(client):
    assert (
        client.post("/aml/transactions", json={"transactions": []}).status_code == 400
    )


def test_gexf_export(client):
    client.post(
        "/aml/transactions",
        json={
            "transactions": [{"sender": "a", "receiver": "b", "amount": 1}],
        },
    )
    res = client.get("/aml/export.gexf")
    assert res.status_code == 200
    assert "<gexf" in res.text
