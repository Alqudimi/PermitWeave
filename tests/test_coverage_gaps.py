from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from permitweave.adapters.evidence_loader import (
    load_contract_report,
    load_evidence_pack,
    load_receipts,
)
from permitweave.adapters.policy_loader import load_policy
from permitweave.application.engine import compile_policy
from permitweave.application.impact import _classify, analyze_impact, forbidden_changes
from permitweave.domain.impact import ImpactClass, ImpactCorpus, ImpactRequest
from permitweave.domain.models import Decision, DecisionEffect, ToolCallRequest
from permitweave.domain.signing import (
    SignatureVerificationError,
    SignedPolicyBundle,
    create_signed_bundle,
    generate_keypair,
    load_private_key,
    load_public_key,
    verify_bundle,
)
from permitweave.interfaces.api import create_app

ROOT = Path(__file__).parents[1]

# --- Impact Analysis Edge Cases ---


def test_classify_all_impact_classes() -> None:
    common = {
        "request_id": "1",
        "explanation": "test",
        "policy_digest": "a" * 64,
        "receipt_id": "r1",
    }
    # Baseline decision: DENY
    d1 = Decision(
        effect=DecisionEffect.DENY, reason_code="BLOCKED", matched_rule_ids=("R1",), **common
    )

    # Transition to ALLOW
    d2 = Decision(effect=DecisionEffect.ALLOW, reason_code="OK", matched_rule_ids=("R2",), **common)
    assert _classify(d1, d2) == ImpactClass.NEWLY_ALLOWED

    # Transition to REQUIRE_APPROVAL
    d3 = Decision(
        effect=DecisionEffect.REQUIRE_APPROVAL,
        reason_code="REVIEW",
        matched_rule_ids=("R3",),
        **common,
    )
    assert _classify(d1, d3) == ImpactClass.APPROVAL_CHANGED

    # Transition from ALLOW to DENY
    assert _classify(d2, d1) == ImpactClass.NEWLY_DENIED

    # REASON_CHANGED (Same effect)
    d4 = Decision(
        effect=DecisionEffect.DENY, reason_code="FORBIDDEN", matched_rule_ids=("R1",), **common
    )
    assert _classify(d1, d4) == ImpactClass.REASON_CHANGED

    # RULE_MATCH_CHANGED (Same effect, same reason)
    d5 = Decision(
        effect=DecisionEffect.DENY,
        reason_code="BLOCKED",
        matched_rule_ids=("R1", "R4"),
        **common,
    )
    assert _classify(d1, d5) == ImpactClass.RULE_MATCH_CHANGED


def test_forbidden_changes_filter() -> None:
    corpus = ImpactCorpus(
        schema_version=1,
        name="test",
        requests=[
            ImpactRequest(
                id="r1",
                request=ToolCallRequest(request_id="1", actor="a", tool="t", correlation_id="c"),
            )
        ],
    )
    # Mock policies
    p1 = compile_policy(load_policy(ROOT / "examples/policy.yml"))
    report = analyze_impact(p1, p1, corpus)

    # Should be UNCHANGED
    assert len(forbidden_changes(report, {ImpactClass.NEWLY_ALLOWED})) == 0
    assert len(forbidden_changes(report, {ImpactClass.UNCHANGED})) == 1


# --- Signing & Integrity Errors ---


def test_signing_key_errors() -> None:
    with pytest.raises(SignatureVerificationError, match="PRIVATE_KEY_INVALID"):
        load_private_key(b"not-a-key")

    with pytest.raises(SignatureVerificationError, match="PUBLIC_KEY_INVALID"):
        load_public_key(b"not-a-key")


def test_bundle_verification_failures() -> None:
    priv, pub = generate_keypair()
    policy = load_policy(ROOT / "examples/policy.yml")
    now = datetime.now(UTC)

    # 1. BUNDLE_EXPIRY_INVALID (expires <= created)
    bundle = create_signed_bundle(
        policy, load_private_key(priv), key_id="k", issuer="i", created_at=now, expires_at=now
    )
    with pytest.raises(SignatureVerificationError, match="BUNDLE_EXPIRY_INVALID"):
        verify_bundle(bundle, load_public_key(pub), now=now)

    # 2. BUNDLE_NOT_YET_VALID
    bundle = create_signed_bundle(
        policy,
        load_private_key(priv),
        key_id="k",
        issuer="i",
        created_at=now + timedelta(days=1),
        expires_at=now + timedelta(days=2),
    )
    with pytest.raises(SignatureVerificationError, match="BUNDLE_NOT_YET_VALID"):
        verify_bundle(bundle, load_public_key(pub), now=now)

    # 3. POLICY_DIGEST_MISMATCH
    bundle = create_signed_bundle(
        policy,
        load_private_key(priv),
        key_id="k",
        issuer="i",
        created_at=now - timedelta(days=1),
        expires_at=now + timedelta(days=1),
    )
    # Manually corrupt policy digest
    tampered = bundle.model_dump()
    tampered["policy_digest"] = "f" * 64
    tampered_bundle = SignedPolicyBundle.model_validate(tampered)
    with pytest.raises(SignatureVerificationError, match="POLICY_DIGEST_MISMATCH"):
        verify_bundle(tampered_bundle, load_public_key(pub), now=now)


# --- Adapters / Loader Errors ---


def test_loader_file_not_found(tmp_path: Path) -> None:
    missing = tmp_path / "missing.json"
    with pytest.raises(ValueError, match="EVIDENCE_FILE_NOT_FOUND"):
        load_evidence_pack(missing)
    with pytest.raises(ValueError, match="RECEIPTS_FILE_NOT_FOUND"):
        load_receipts(missing)


def test_loader_too_large(tmp_path: Path) -> None:
    large = tmp_path / "large.json"
    large.write_bytes(b"x" * (10 * 1024 * 1024))  # > 8MB
    with pytest.raises(ValueError, match="RECEIPTS_TOO_LARGE"):
        load_receipts(large)


def test_loader_invalid_json(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("not json")
    with pytest.raises(ValueError, match="CONTRACT_REPORT_INVALID"):
        load_contract_report(bad)


# --- API Error Paths ---


def test_api_validation_failure(tmp_path: Path) -> None:
    # Create an invalid policy file
    bad_policy = tmp_path / "bad.yml"
    bad_policy.write_text("invalid: yaml: content: [")

    client = TestClient(create_app(bad_policy, tmp_path / "receipts.jsonl"))
    response = client.post("/v1/policies/validate")
    assert response.status_code == 422
    assert response.json()["detail"]["code"] != ""


def test_api_explain_failure(tmp_path: Path) -> None:
    # Valid file but trigger value error during compilation (e.g. empty)
    empty = tmp_path / "empty.yml"
    empty.write_text("")

    client = TestClient(create_app(empty, tmp_path / "receipts.jsonl"))
    response = client.post(
        "/v1/decisions/explain", json={"request_id": "1", "actor": "a", "tool": "t"}
    )
    assert response.status_code == 422
