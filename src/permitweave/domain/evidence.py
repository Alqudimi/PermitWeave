from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from permitweave.domain.contracts import ContractTestReport
from permitweave.domain.integrity import sha256
from permitweave.domain.signing import SignedPolicyBundle, bundle_artifact_digest


class EvidencePack(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: int = Field(ge=1, le=1)
    generated_at: str = Field(min_length=1, max_length=64)
    bundle_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    policy_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    signer_key_id: str = Field(min_length=1, max_length=128)
    issuer: str = Field(min_length=1, max_length=256)
    bundle_expires_at: str = Field(min_length=1, max_length=64)
    contract_report_digest: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    contract_suite_name: str | None = None
    contract_status: bool | None = None
    contract_total: int | None = Field(default=None, ge=0)
    contract_passed: int | None = Field(default=None, ge=0)
    contract_failed: int | None = Field(default=None, ge=0)
    receipt_chain_valid: bool | None = None
    receipt_chain_reason: str | None = None
    receipt_count: int = Field(default=0, ge=0)
    decision_summaries: list[dict[str, Any]] = Field(default_factory=list, max_length=10000)
    pack_digest: str = Field(pattern=r"^[a-f0-9]{64}$")

    def unsigned_payload(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude={"pack_digest"})

    def verify_digest(self) -> bool:
        return sha256(self.unsigned_payload()) == self.pack_digest


def create_evidence_pack(
    bundle: SignedPolicyBundle,
    *,
    contract_report: ContractTestReport | None = None,
    receipt_chain_valid: bool | None = None,
    receipt_chain_reason: str | None = None,
    receipt_records: list[dict[str, Any]] | None = None,
    generated_at: datetime | None = None,
) -> EvidencePack:
    report_payload = contract_report.model_dump(mode="json") if contract_report else None
    receipts = receipt_records or []
    payload: dict[str, Any] = {
        "schema_version": 1,
        "generated_at": _timestamp(generated_at or datetime.now(UTC)),
        "bundle_digest": bundle_artifact_digest(bundle),
        "policy_digest": bundle.policy_digest,
        "signer_key_id": bundle.key_id,
        "issuer": bundle.issuer,
        "bundle_expires_at": bundle.expires_at,
        "contract_report_digest": sha256(report_payload) if report_payload else None,
        "contract_suite_name": contract_report.suite_name if contract_report else None,
        "contract_status": contract_report.is_success if contract_report else None,
        "contract_total": contract_report.total if contract_report else None,
        "contract_passed": contract_report.passed if contract_report else None,
        "contract_failed": contract_report.failed if contract_report else None,
        "receipt_chain_valid": receipt_chain_valid,
        "receipt_chain_reason": receipt_chain_reason,
        "receipt_count": len(receipts),
        "decision_summaries": [_decision_summary(record) for record in receipts],
    }
    return EvidencePack(**payload, pack_digest=sha256(payload))


def _decision_summary(record: dict[str, Any]) -> dict[str, Any]:
    decision = record.get("decision", {})
    return {
        "receipt_id": record.get("receipt_id"),
        "receipt_digest": record.get("receipt_digest"),
        "request_id": decision.get("request_id"),
        "effect": decision.get("effect"),
        "reason_code": decision.get("reason_code"),
        "policy_digest": record.get("policy_digest"),
    }


def _timestamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")
