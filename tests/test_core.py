from pathlib import Path

import pytest

from permitweave.adapters.policy_loader import load_policy
from permitweave.application.engine import compile_policy, decide
from permitweave.application.receipts import ReceiptChain
from permitweave.application.service import evaluate
from permitweave.domain.models import DecisionEffect, ToolCallRequest

ROOT = Path(__file__).parents[1]


def request(tool: str = "read_repository", side_effect: str = "PURE") -> ToolCallRequest:
    return ToolCallRequest(
        request_id="test-1",
        actor="developer-agent",
        tool=tool,
        arguments={"token": "secret-value"},
        capabilities=["repo:read", "release:publish"]
        if tool == "publish_release"
        else ["repo:read"],
        side_effect=side_effect,
        correlation_id="test-session",
    )


def test_policy_allows_read() -> None:
    compiled = compile_policy(load_policy(ROOT / "examples/policy.yml"))
    effect, code, _, matched = decide(compiled, request())
    assert effect is DecisionEffect.ALLOW
    assert code == "RULE_ALLOW"
    assert matched == ("allow-read-repository",)


def test_policy_requires_approval_for_publish() -> None:
    compiled = compile_policy(load_policy(ROOT / "examples/policy.yml"))
    result = evaluate(compiled, request("publish_release", "EXTERNAL_WRITE"))
    assert result.effect is DecisionEffect.REQUIRE_APPROVAL
    assert result.reason_code == "RULE_REQUIRE_APPROVAL"


def test_default_denies_unknown_tool() -> None:
    compiled = compile_policy(load_policy(ROOT / "examples/policy.yml"))
    result = evaluate(compiled, request("unknown_tool"))
    assert result.effect is DecisionEffect.DENY
    assert result.reason_code == "DEFAULT_DENY"


def test_destructive_is_denied() -> None:
    compiled = compile_policy(load_policy(ROOT / "examples/policy.yml"))
    result = evaluate(compiled, request("read_repository", "DESTRUCTIVE"))
    assert result.effect is DecisionEffect.DENY
    assert result.reason_code == "RULE_DENY"


def test_receipt_redacts_secrets_and_verifies(tmp_path: Path) -> None:
    compiled = compile_policy(load_policy(ROOT / "examples/policy.yml"))
    tool_request = request()
    result = evaluate(compiled, tool_request)
    chain = ReceiptChain(tmp_path / "receipts.jsonl")
    receipt = chain.append(tool_request, result, compiled.document.redacted_fields)
    assert receipt.request["arguments"]["token"] == "[REDACTED]"
    assert chain.verify() == (True, "CHAIN_VALID")


def test_receipt_tampering_is_detected(tmp_path: Path) -> None:
    compiled = compile_policy(load_policy(ROOT / "examples/policy.yml"))
    chain_path = tmp_path / "receipts.jsonl"
    chain = ReceiptChain(chain_path)
    chain.append(request(), evaluate(compiled, request()), compiled.document.redacted_fields)
    chain_path.write_text(
        chain_path.read_text().replace(
            "Read-only repository access is allowed.", "Tampered explanation"
        ),
        encoding="utf-8",
    )
    assert chain.verify()[0] is False


def test_duplicate_rule_ids_fail() -> None:
    compiled = load_policy(ROOT / "examples/policy.yml").model_copy(deep=True)
    compiled.rules[1].id = compiled.rules[0].id
    with pytest.raises(ValueError, match="POLICY_DUPLICATE_RULE_ID"):
        compile_policy(compiled)
