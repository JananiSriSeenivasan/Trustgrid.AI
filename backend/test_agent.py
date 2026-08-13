import os
import uuid
os.environ.setdefault("AGENT_REGISTRATION_KEY", "test-agent-key")
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)
REGISTRATION_KEY = os.getenv("AGENT_REGISTRATION_KEY")


def test_agent_registration_and_authentication():
    agent_name = f"test-agent-{uuid.uuid4().hex[:8]}"
    response = client.post(
        "/agent/register",
        json={"agent_name": agent_name, "hostname": "host.local", "version": "1.0.0"},
        headers={"X-Agent-Registration-Key": REGISTRATION_KEY},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["agent_id"].startswith("agent_")
    assert len(body["agent_secret"]) == 64

    auth_response = client.post(
        "/agent/authenticate",
        json={"agent_id": body["agent_id"], "agent_secret": body["agent_secret"]},
    )
    assert auth_response.status_code == 200
    auth_body = auth_response.json()
    assert auth_body["token_type"] == "bearer"
    assert "access_token" in auth_body


def test_agent_heartbeat_requires_authentication():
    response = client.post(
        "/agent/heartbeat",
        json={"version": "1.0.0", "hostname": "host.local"},
    )
    assert response.status_code == 401


def test_invalid_agent_credential():
    response = client.post(
        "/agent/authenticate",
        json={"agent_id": "agent_invalid", "agent_secret": "wrongsecret"},
    )
    assert response.status_code == 401


def obtain_user_token():
    email = f"user_{uuid.uuid4().hex[:8]}@example.com"
    password = "Test1234!"
    register_resp = client.post(
        "/auth/register",
        json={"email": email, "password": password, "full_name": "Test User"},
    )
    assert register_resp.status_code == 200
    login_resp = client.post("/auth/login", data={"username": email, "password": password})
    assert login_resp.status_code == 200
    return login_resp.json()["access_token"]


def test_unauthorized_scan_request():
    response = client.post(
        "/agent/scan/request",
        json={
            "agent_id": "agent_invalid",
            "target": "127.0.0.1",
            "mode": "live",
            "authorized": False,
        },
    )
    assert response.status_code == 401


def test_agent_scan_workflow():
    agent_name = f"workflow-agent-{uuid.uuid4().hex[:8]}"
    register_resp = client.post(
        "/agent/register",
        json={"agent_name": agent_name, "hostname": "workflow.local", "version": "1.0.0"},
        headers={"X-Agent-Registration-Key": REGISTRATION_KEY},
    )
    assert register_resp.status_code == 200
    agent_info = register_resp.json()

    auth_resp = client.post(
        "/agent/authenticate",
        json={"agent_id": agent_info["agent_id"], "agent_secret": agent_info["agent_secret"]},
    )
    token = auth_resp.json()["access_token"]
    agent_headers = {"Authorization": f"Bearer {token}"}

    heartbeat_resp = client.post(
        "/agent/heartbeat", json={"version": "1.0.0", "hostname": "workflow.local"}, headers=agent_headers)
    assert heartbeat_resp.status_code == 200
    assert heartbeat_resp.json()["status"] == "ok"

    user_token = obtain_user_token()
    user_headers = {"Authorization": f"Bearer {user_token}"}
    queue_resp = client.post(
        "/agent/scan/request",
        json={
            "agent_id": agent_info["agent_id"],
            "target": "127.0.0.1",
            "mode": "demo",
            "authorized": False,
            "requested_by": "tester@example.com",
        },
        headers=user_headers,
    )
    assert queue_resp.status_code == 200
    request_id = queue_resp.json()["request_id"]

    pending_resp = client.get("/agent/scan/pending", headers=agent_headers)
    assert pending_resp.status_code == 200
    assert pending_resp.json()["request_id"] == request_id

    status_resp = client.post(
        "/agent/scan/status",
        json={"request_id": request_id, "status": "running"},
        headers=agent_headers,
    )
    assert status_resp.status_code == 200
    assert status_resp.json()["status"] == "running"

    scan_response = client.post(
        "/agent/scan/result",
        json={"request_id": request_id, "status": "completed", "result": [{"ip": "127.0.0.1", "scan_metadata": {"mode": "demo", "source": "simulated"}}]},
        headers=agent_headers,
    )
    assert scan_response.status_code == 200
    assert scan_response.json()["status"] == "completed"


def test_failed_scan_result_upload():
    agent_name = f"failed-agent-{uuid.uuid4().hex[:8]}"
    register_resp = client.post(
        "/agent/register",
        json={"agent_name": agent_name, "hostname": "failed.local", "version": "1.0.0"},
        headers={"X-Agent-Registration-Key": REGISTRATION_KEY},
    )
    agent_info = register_resp.json()
    auth_resp = client.post(
        "/agent/authenticate",
        json={"agent_id": agent_info["agent_id"], "agent_secret": agent_info["agent_secret"]},
    )
    token = auth_resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    response = client.post(
        "/agent/scan/result",
        json={"request_id": "missing", "status": "failed", "result": []},
        headers=headers,
    )
    assert response.status_code == 404


def run_tests():
    test_agent_registration_and_authentication()
    test_agent_heartbeat_requires_authentication()
    test_invalid_agent_credential()
    test_unauthorized_scan_request()
    test_agent_scan_workflow()
    test_failed_scan_result_upload()
    print("ALL AGENT TESTS PASSED")


if __name__ == "__main__":
    run_tests()
