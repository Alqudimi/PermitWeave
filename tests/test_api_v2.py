from pathlib import Path

from fastapi.testclient import TestClient

from permitweave.interfaces.api import create_app

ROOT = Path(__file__).parents[1]


def test_explain_endpoint_is_side_effect_free(tmp_path: Path) -> None:
    receipt_path = tmp_path / "receipts.jsonl"
    client = TestClient(create_app(ROOT / "examples/policy.yml", receipt_path))
    response = client.post(
        "/v1/decisions/explain",
        json={
            "request_id": "explain-1",
            "actor": "developer-agent",
            "tool": "read_repository",
            "arguments": {"path": "README.md"},
            "capabilities": ["repo:read"],
            "side_effect": "PURE",
            "correlation_id": "explain-session",
        },
    )
    assert response.status_code == 200
    assert response.json()["effect"] == "ALLOW"
    assert not receipt_path.exists()
