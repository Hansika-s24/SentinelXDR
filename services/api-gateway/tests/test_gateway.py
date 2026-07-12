"""Gateway tests: auth gate, aggregation via a fake upstream, and WS auth.

No upstream services run — a StaticUpstream returns canned data, so this
verifies the BFF's composition and security, not the microservices themselves.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from gateway.config import GatewaySettings
from gateway.live import ConnectionManager
from gateway.main import create_app
from starlette.websockets import WebSocketDisconnect

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


class StaticUpstream:
    incidents = [
        {
            "incident_id": "i1",
            "title": "C2 beacon",
            "status": "new",
            "risk_score": 90,
            "severity": "critical",
            "signals": [],
            "asset_hostname": "web01",
        },
        {
            "incident_id": "i2",
            "title": "Recon",
            "status": "resolved",
            "risk_score": 40,
            "severity": "medium",
            "signals": [],
            "asset_hostname": "db01",
        },
    ]

    async def list_incidents(self, limit: int = 100):
        return self.incidents[:limit]

    async def get_incident(self, incident_id: str):
        return next((i for i in self.incidents if i["incident_id"] == incident_id), None)

    async def analyze(self, incident: dict):
        return {
            "summary": "test",
            "recommended_actions": [],
            "likely_attack_path": [],
            "confidence": 0.5,
            "generated_by_fallback": True,
        }

    async def report_stats(self, incidents: list[dict]):
        return {
            "total_incidents": len(incidents),
            "by_severity": {},
            "average_risk": 65.0,
            "attack_coverage": {},
            "top_assets": [],
        }

    async def list_assets(self):
        return [{"hostname": "web01", "criticality": "high"}]

    async def enrich_ip(self, ip: str):
        return {"observable": ip, "disposition": "malicious", "score": 90}


def _client() -> TestClient:
    app = create_app(GatewaySettings(environment="test"))
    client = TestClient(app)
    client.app.state.upstream = StaticUpstream()
    return client


def _token(client: TestClient) -> str:
    resp = client.post(
        "/api/v1/auth/login", data={"username": "admin", "password": "sentinel"}
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


def test_login_rejects_bad_credentials():
    with _client() as client:
        resp = client.post(
            "/api/v1/auth/login", data={"username": "admin", "password": "wrong"}
        )
        assert resp.status_code == 401


def test_protected_endpoint_requires_token():
    with _client() as client:
        assert client.get("/api/v1/incidents").status_code == 401


def test_incidents_with_token():
    with _client() as client:
        headers = {"Authorization": f"Bearer {_token(client)}"}
        resp = client.get("/api/v1/incidents", headers=headers)
        assert resp.status_code == 200
        assert len(resp.json()) == 2


def test_incident_detail_composes_analysis():
    with _client() as client:
        headers = {"Authorization": f"Bearer {_token(client)}"}
        resp = client.get("/api/v1/incidents/i1", headers=headers)
        assert resp.status_code == 200
        body = resp.json()
        assert body["incident"]["title"] == "C2 beacon"
        assert body["analysis"]["generated_by_fallback"] is True


def test_dashboard_aggregates():
    with _client() as client:
        headers = {"Authorization": f"Bearer {_token(client)}"}
        resp = client.get("/api/v1/dashboard", headers=headers)
        assert resp.status_code == 200
        body = resp.json()
        assert body["stats"]["total_incidents"] == 2
        assert body["open_count"] == 1  # only i1 is open


def test_websocket_requires_valid_token():
    # No token -> server closes with policy violation before accept completes.
    with _client() as client, pytest.raises(WebSocketDisconnect):  # noqa: SIM117
        with client.websocket_connect("/api/v1/ws/incidents") as ws:
            ws.receive_text()


async def test_connection_manager_broadcast():
    manager = ConnectionManager()

    class FakeWS:
        def __init__(self):
            self.sent = []

        async def accept(self):
            pass

        async def send_text(self, msg):
            self.sent.append(msg)

    ws = FakeWS()
    await manager.connect(ws)
    await manager.broadcast("hello")
    assert ws.sent == ["hello"]
    assert manager.count == 1
