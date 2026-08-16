from pathlib import Path

from fastapi.testclient import TestClient

from permitweave.interfaces.api import create_app

ROOT = Path(__file__).parents[1]


def test_health_and_decision_api(tmp_path: Path) -> None:
    client = TestClient(create_app(ROOT / "examples/policy.yml", tmp_path / "receipts.jsonl"))
    assert client.get("/health").json() == {"status": "ok"}
    response = client.post(
        "/v1/decisions",
        json={
            "request_id": "api-1",
            "actor": "developer-agent",
            "tool": "read_repository",
            "arguments": {"path": "README.md"},
            "capabilities": ["repo:read"],
            "side_effect": "PURE",
            "correlation_id": "api-session",
        },
    )
    assert response.status_code == 200
    assert response.json()["effect"] == "ALLOW"
    assert client.get("/v1/receipts/verify").json()["valid"] is True


def test_api_rejects_extra_fields(tmp_path: Path) -> None:
    client = TestClient(create_app(ROOT / "examples/policy.yml", tmp_path / "receipts.jsonl"))
    response = client.post("/v1/decisions", json={"request_id": "x", "unexpected": True})
    assert response.status_code == 422
