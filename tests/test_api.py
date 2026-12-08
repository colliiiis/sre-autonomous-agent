from fastapi.testclient import TestClient

from api.main import app

client = TestClient(app)


def test_health_endpoint() -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_alert_storm_deduplication_and_hitl_approve_idempotency() -> None:
    log_1 = "[P1_CRITICAL] 2026-12-08 12:00:01 Code: 241 Memory limit exceeded: 18.1 GiB"
    log_2 = "[P1_CRITICAL] 2026-12-08 12:00:04 Code: 241 Memory limit exceeded: 18.9 GiB"

    r1 = client.post("/incidents", json={"raw_log": log_1})
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["status"] == "AWAITING_APPROVAL"
    tid = d1["thread_id"]

    r2 = client.post("/incidents", json={"raw_log": log_2})
    assert r2.json()["thread_id"] == tid

    app_resp = client.post(f"/incidents/{tid}/approve", json={"comment": "LGTM"})
    assert app_resp.status_code == 200
    assert app_resp.json()["status"] == "COMPLETED"

    dup_resp = client.post(f"/incidents/{tid}/approve", json={"comment": "Retry"})
    assert dup_resp.status_code == 409


def test_hitl_reject_workflow() -> None:
    log = "[P1_CRITICAL] KEEPER_EXCEPTION Code: 999 quorum lost"
    r = client.post("/incidents", json={"raw_log": log})
    tid = r.json()["thread_id"]
    rej = client.post(f"/incidents/{tid}/reject", json={"comment": "Maintenance window"})
    assert rej.status_code == 200
    assert rej.json()["status"] == "REJECTED"
