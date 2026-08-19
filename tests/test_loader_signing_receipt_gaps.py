"""Coverage-gap tests for loaders, signing, receipts, models, and the API.

Baseline uncovered areas (88.73%):
- adapters/bundle_loader.py (NOT_FOUND / TOO_LARGE / INVALID paths)
- adapters/contract_loader.py (NOT_FOUND / TOO_LARGE / INVALID, YAML branch)
- adapters/policy_loader.py (NOT_FOUND / TOO_LARGE / INVALID, YAML branch)
- domain/signing.py (key load errors, timestamp/expiry/digest/signature
  verification branches)
- application/receipts.py (previous digest loop, tampered chains)
- domain/models.py (validator error branches)
- interfaces/api.py (422 error paths on all endpoints)

Production code is intentionally not modified: this file only adds tests.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from permitweave.adapters.bundle_loader import MAX_BUNDLE_BYTES, load_bundle
from permitweave.adapters.contract_loader import MAX_SUITE_BYTES, load_contract_suite
from permitweave.adapters.policy_loader import MAX_POLICY_BYTES, load_policy
from permitweave.domain.integrity import canonical_json, canonical_policy_payload, sha256
from permitweave.domain.models import DecisionEffect, PolicyDocument, ToolCallRequest
from permitweave.domain.signing import (
    SignatureVerificationError,
    create_signed_bundle,
    generate_keypair,
    load_private_key,
    load_public_key,
    verify_bundle,
)
from permitweave.interfaces.api import create_app

ROOT = Path(__file__).parents[1]
POLICY = ROOT / "examples/policy.yml"
NOW = datetime(2026, 8, 18, 12, 0, tzinfo=UTC)


# ---------------------------------------------------------------------------
# Loader adapters: not-found, too-large, and invalid-encoding paths
# ---------------------------------------------------------------------------


class TestBundleLoader:
    def test_missing_file_raises_not_found(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="BUNDLE_FILE_NOT_FOUND"):
            load_bundle(tmp_path / "missing.json")

    def test_oversized_file_raises_too_large(self, tmp_path: Path) -> None:
        oversized = tmp_path / "big.json"
        oversized.write_text(
            json.dumps({"schema_version": 1}) + " " * (MAX_BUNDLE_BYTES + 1),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="BUNDLE_TOO_LARGE"):
            load_bundle(oversized)

    def test_invalid_json_raises_invalid(self, tmp_path: Path) -> None:
        broken = tmp_path / "broken.json"
        broken.write_text("{not valid json", encoding="utf-8")
        with pytest.raises(ValueError, match="BUNDLE_INVALID"):
            load_bundle(broken)

    def test_unreadable_file_raises_invalid(self, tmp_path: Path) -> None:
        unreadable = tmp_path / "unreadable.json"
        unreadable.write_text("{}", encoding="utf-8")
        unreadable.chmod(0o000)
        try:
            with pytest.raises(ValueError, match="BUNDLE_INVALID"):
                load_bundle(unreadable)
        finally:
            unreadable.chmod(0o644)


class TestPolicyLoader:
    def test_missing_file_raises_not_found(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="POLICY_FILE_NOT_FOUND"):
            load_policy(tmp_path / "missing.yml")

    def test_oversized_file_raises_too_large(self, tmp_path: Path) -> None:
        oversized = tmp_path / "big.yml"
        oversized.write_text(
            "schema_version: 1\n" + " " * (MAX_POLICY_BYTES + 1),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="POLICY_TOO_LARGE"):
            load_policy(oversized)

    def test_invalid_json_raises_invalid(self, tmp_path: Path) -> None:
        broken = tmp_path / "broken.json"
        broken.write_text("{broken", encoding="utf-8")
        with pytest.raises(ValueError, match="POLICY_INVALID"):
            load_policy(broken)

    def test_invalid_yaml_raises_invalid(self, tmp_path: Path) -> None:
        broken = tmp_path / "broken.yml"
        broken.write_text("schema_version: [\nbroken: yaml:", encoding="utf-8")
        with pytest.raises(ValueError, match="POLICY_INVALID"):
            load_policy(broken)


class TestContractLoader:
    def test_missing_file_raises_not_found(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="TEST_SUITE_FILE_NOT_FOUND"):
            load_contract_suite(tmp_path / "missing.json")

    def test_oversized_file_raises_too_large(self, tmp_path: Path) -> None:
        oversized = tmp_path / "big.json"
        oversized.write_text(
            json.dumps({"name": "suite"}) + " " * (MAX_SUITE_BYTES + 1),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="TEST_SUITE_TOO_LARGE"):
            load_contract_suite(oversized)

    def test_invalid_json_raises_invalid(self, tmp_path: Path) -> None:
        broken = tmp_path / "broken.json"
        broken.write_text("{broken", encoding="utf-8")
        with pytest.raises(ValueError, match="TEST_SUITE_INVALID"):
            load_contract_suite(broken)

    def test_invalid_yaml_raises_invalid(self, tmp_path: Path) -> None:
        broken = tmp_path / "broken.yml"
        broken.write_text("name: [\nbroken: yaml:", encoding="utf-8")
        with pytest.raises(ValueError, match="TEST_SUITE_INVALID"):
            load_contract_suite(broken)


# ---------------------------------------------------------------------------
# Signing: key-loading errors and every verification branch
# ---------------------------------------------------------------------------


class TestKeyLoading:
    def test_invalid_pem_private_key_is_rejected(self) -> None:
        with pytest.raises(SignatureVerificationError) as exc:
            load_private_key(b"not a pem private key")
        assert exc.value.code == "PRIVATE_KEY_INVALID"

    def test_public_pem_for_private_slot_is_rejected(self) -> None:
        _, public_bytes = generate_keypair()
        with pytest.raises(SignatureVerificationError) as exc:
            load_private_key(public_bytes)
        assert exc.value.code == "PRIVATE_KEY_INVALID"

    def test_invalid_pem_public_key_is_rejected(self) -> None:
        with pytest.raises(SignatureVerificationError) as exc:
            load_public_key(b"not a pem public key")
        assert exc.value.code == "PUBLIC_KEY_INVALID"

    def test_private_pem_for_public_slot_is_rejected(self) -> None:
        private_bytes, _ = generate_keypair()
        with pytest.raises(SignatureVerificationError) as exc:
            load_public_key(private_bytes)
        assert exc.value.code == "PUBLIC_KEY_INVALID"


def _signed_bundle(
    private_bytes: bytes,
    created_at: datetime | None = None,
    expires_at: datetime | None = None,
) -> object:
    return create_signed_bundle(
        load_policy(POLICY),
        load_private_key(private_bytes),
        key_id="gap-tests",
        issuer="permitweave-tests",
        created_at=created_at or datetime(2026, 8, 17, 10, 0, tzinfo=UTC),
        expires_at=expires_at or datetime(2026, 8, 19, 10, 0, tzinfo=UTC),
    )


class TestBundleVerification:
    def test_malformed_created_at_timestamp_is_rejected(self) -> None:
        private_bytes, _ = generate_keypair()
        bundle = _signed_bundle(private_bytes)
        broken = bundle.model_copy(update={"created_at": "not-a-timestamp"})
        with pytest.raises(SignatureVerificationError) as exc:
            verify_bundle(broken, load_public_key(generate_keypair()[1]), now=NOW)
        assert exc.value.code == "BUNDLE_TIMESTAMP_INVALID"

    def test_expiry_before_creation_is_rejected(self) -> None:
        private_bytes, _ = generate_keypair()
        bundle = _signed_bundle(
            private_bytes,
            created_at=datetime(2026, 8, 19, 10, 0, tzinfo=UTC),
            expires_at=datetime(2026, 8, 18, 10, 0, tzinfo=UTC),
        )
        with pytest.raises(SignatureVerificationError) as exc:
            verify_bundle(bundle, load_public_key(generate_keypair()[1]), now=NOW)
        assert exc.value.code == "BUNDLE_EXPIRY_INVALID"

    def test_bundle_not_yet_valid_is_rejected(self) -> None:
        private_bytes, _ = generate_keypair()
        bundle = create_signed_bundle(
            load_policy(POLICY),
            load_private_key(private_bytes),
            key_id="gap-tests",
            issuer="permitweave-tests",
            created_at=datetime(2026, 8, 21, 10, 0, tzinfo=UTC),
            expires_at=datetime(2026, 8, 25, 10, 0, tzinfo=UTC),
        )
        with pytest.raises(SignatureVerificationError) as exc:
            verify_bundle(bundle, load_public_key(generate_keypair()[1]), now=NOW)
        assert exc.value.code == "BUNDLE_NOT_YET_VALID"

    def test_expired_bundle_is_rejected(self) -> None:
        private_bytes, _ = generate_keypair()
        bundle = create_signed_bundle(
            load_policy(POLICY),
            load_private_key(private_bytes),
            key_id="gap-tests",
            issuer="permitweave-tests",
            created_at=datetime(2026, 8, 10, 10, 0, tzinfo=UTC),
            expires_at=datetime(2026, 8, 15, 10, 0, tzinfo=UTC),
        )
        with pytest.raises(SignatureVerificationError) as exc:
            verify_bundle(bundle, load_public_key(generate_keypair()[1]), now=NOW)
        assert exc.value.code == "BUNDLE_EXPIRED"

    def test_tampered_policy_digest_is_rejected(self) -> None:
        private_bytes, public_bytes = generate_keypair()
        bundle = _signed_bundle(private_bytes)
        tampered = bundle.model_copy(update={"policy_digest": "0" * len(bundle.policy_digest)})
        with pytest.raises(SignatureVerificationError) as exc:
            verify_bundle(tampered, load_public_key(public_bytes), now=NOW)
        assert exc.value.code == "POLICY_DIGEST_MISMATCH"

    def test_wrong_signature_is_rejected(self) -> None:
        private_bytes, other_public_bytes = generate_keypair()
        bundle = _signed_bundle(private_bytes)
        wrong_signature = bundle.model_copy(
            update={"signature": base64.b64encode(b"fake signature").decode("ascii")}
        )
        with pytest.raises(SignatureVerificationError) as exc:
            verify_bundle(wrong_signature, load_public_key(other_public_bytes), now=NOW)
        assert exc.value.code == "SIGNATURE_INVALID"

    def test_canonical_payload_digest_matches_policy(self) -> None:
        policy = load_policy(POLICY)
        expected = sha256(canonical_policy_payload(policy))
        private_bytes, _ = generate_keypair()
        bundle = _signed_bundle(private_bytes)
        assert bundle.policy_digest == expected


# ---------------------------------------------------------------------------
# Receipts: previous digest, link mismatch, and digest mismatch
# ---------------------------------------------------------------------------


class TestReceiptChainTampering:
    def test_append_chains_previous_digest(self, tmp_path: Path) -> None:
        from permitweave.application.receipts import ReceiptChain
        from permitweave.domain.models import Decision

        chain = ReceiptChain(tmp_path / "receipts.jsonl")
        request = ToolCallRequest(
            request_id="t-1",
            actor="ci",
            tool="exec",
            arguments={"cmd": "ls"},
            correlation_id="sess-1",
        )
        policy = load_policy(POLICY)
        decision = Decision(
            request_id="t-1",
            effect=DecisionEffect.DENY,
            reason_code="RULE_DENY",
            explanation="denied",
            matched_rule_ids=("deny-all",),
            policy_digest=sha256(canonical_policy_payload(policy)),
            receipt_id="r1",
        )
        first = chain.append(request, decision, frozenset())
        second = chain.append(request, decision, frozenset())
        assert second.previous_digest == first.receipt_digest

    def test_tampered_link_is_detected(self, tmp_path: Path) -> None:
        from permitweave.application.receipts import ReceiptChain

        chain_path = tmp_path / "receipts.jsonl"
        chain = ReceiptChain(chain_path)
        request = ToolCallRequest(
            request_id="t-1",
            actor="ci",
            tool="exec",
            arguments={"cmd": "ls"},
            correlation_id="sess-1",
        )
        policy = load_policy(POLICY)
        from permitweave.domain.models import Decision

        decision = Decision(
            request_id="t-1",
            effect=DecisionEffect.DENY,
            reason_code="RULE_DENY",
            explanation="denied",
            matched_rule_ids=("deny-all",),
            policy_digest=sha256(canonical_policy_payload(policy)),
            receipt_id="r1",
        )
        chain.append(request, decision, frozenset())
        chain.append(request, decision, frozenset())
        # Corrupt the stored digest of the first record and rewrite both
        # lines with canonical JSON so the second record still links
        # correctly to the (now corrupt) first digest.
        raw = chain_path.read_bytes()
        first_line, second_line = raw.strip().split(b"\n")
        first = json.loads(first_line)
        first["receipt_digest"] = "0" * 64
        chain_path.write_bytes(
            canonical_json(first) + b"\n" + canonical_json(json.loads(second_line)) + b"\n"
        )

        valid, reason = ReceiptChain(chain_path).verify()
        assert not valid
        assert reason.startswith("DIGEST_MISMATCH:")

    def test_tampered_record_digest_is_detected(self, tmp_path: Path) -> None:
        from permitweave.application.receipts import ReceiptChain
        from permitweave.domain.models import Decision

        chain_path = tmp_path / "receipts.jsonl"
        chain = ReceiptChain(chain_path)
        request = ToolCallRequest(
            request_id="t-1",
            actor="ci",
            tool="exec",
            arguments={"cmd": "ls"},
            correlation_id="sess-1",
        )
        policy = load_policy(POLICY)
        decision = Decision(
            request_id="t-1",
            effect=DecisionEffect.DENY,
            reason_code="RULE_DENY",
            explanation="denied",
            matched_rule_ids=("deny-all",),
            policy_digest=sha256(canonical_policy_payload(policy)),
            receipt_id="r1",
        )
        chain.append(request, decision, frozenset())

        # Build a second (valid) record whose previous_digest points nowhere
        # and append it verbatim, then sever the chain by rewriting the link.
        second_record = chain.append(request, decision, frozenset())
        assert second_record.previous_digest
        raw = chain_path.read_bytes()
        first_line, second_line = raw.strip().split(b"\n")
        second = json.loads(second_line)
        severed = dict(second)
        severed["previous_digest"] = "0" * 64
        chain_path.write_bytes(first_line + b"\n" + canonical_json(severed) + b"\n")

        valid, reason = ReceiptChain(chain_path).verify()
        assert not valid
        assert reason.startswith("CHAIN_LINK_MISMATCH:")


# ---------------------------------------------------------------------------
# Models: validator error branches
# ---------------------------------------------------------------------------


class TestModelValidators:
    def test_non_list_capabilities_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="capabilities must be a list of strings"):
            ToolCallRequest(
                request_id="t-1",
                actor="ci",
                tool="exec",
                correlation_id="sess-1",
                capabilities="shell",
            )

    def test_empty_capability_name_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="capability names must be non-empty"):
            ToolCallRequest(
                request_id="t-1",
                actor="ci",
                tool="exec",
                correlation_id="sess-1",
                capabilities=[""],
            )

    def test_non_list_actors_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="selector must be a list of strings"):
            PolicyDocument(
                schema_version=1,
                default_effect=DecisionEffect.DENY,
                rules=[
                    {
                        "id": "deny-all",
                        "effect": "deny",
                        "actors": "everyone",
                        "reason": "deny everything",
                    }
                ],
            )

    def test_non_list_redacted_fields_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="redacted_fields must be a list of strings"):
            PolicyDocument(
                schema_version=1,
                default_effect=DecisionEffect.DENY,
                rules=[
                    {
                        "id": "deny-all",
                        "effect": "deny",
                        "actors": [],
                        "reason": "deny everything",
                    }
                ],
                redacted_fields="all",
            )


# ---------------------------------------------------------------------------
# API: 422 error paths on every endpoint
# ---------------------------------------------------------------------------


class TestApiErrorPaths:
    def test_validate_policy_returns_422_for_invalid_policy(self, tmp_path: Path) -> None:
        from fastapi.testclient import TestClient

        broken = tmp_path / "broken.yml"
        broken.write_text("schema_version: [\nbroken:", encoding="utf-8")
        client = TestClient(create_app(broken, tmp_path / "receipts.jsonl"))
        response = client.post("/v1/policies/validate", json={})
        assert response.status_code == 422
        detail = response.json()["detail"]
        assert "POLICY_INVALID" in str(detail)

    def test_explain_decision_returns_422_for_unreadable_policy(self, tmp_path: Path) -> None:
        from fastapi.testclient import TestClient

        client = TestClient(create_app(tmp_path / "missing.yml", tmp_path / "receipts.jsonl"))
        response = client.post(
            "/v1/decisions/explain",
            json={"tool": "exec", "actor": "ci", "input": {}},
        )
        assert response.status_code == 422

    def test_decision_returns_422_for_invalid_policy(self, tmp_path: Path) -> None:
        from fastapi.testclient import TestClient

        broken = tmp_path / "broken.yml"
        broken.write_text("schema_version: [\nbroken:", encoding="utf-8")
        client = TestClient(create_app(broken, tmp_path / "receipts.jsonl"))
        response = client.post("/v1/decisions", json={"tool": "exec", "actor": "ci", "input": {}})
        assert response.status_code == 422
