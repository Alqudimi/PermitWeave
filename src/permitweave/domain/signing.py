from __future__ import annotations

import base64
from datetime import UTC, datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field

from permitweave.domain.integrity import canonical_json, canonical_policy_payload, sha256
from permitweave.domain.models import PolicyDocument


class SignatureVerificationError(ValueError):
    """Raised when a policy bundle cannot be trusted."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class SignedPolicyBundle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: int = Field(ge=1, le=1)
    key_id: str = Field(min_length=1, max_length=128)
    issuer: str = Field(min_length=1, max_length=256)
    created_at: str = Field(min_length=1, max_length=64)
    expires_at: str = Field(min_length=1, max_length=64)
    policy: PolicyDocument
    policy_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    contract_digest: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    signature: str = Field(min_length=1, max_length=256)

    def signing_payload(self) -> dict[str, Any]:
        payload = self.model_dump(mode="json", exclude={"signature"})
        payload["policy"] = canonical_policy_payload(self.policy)
        return payload

    def signing_bytes(self) -> bytes:
        return canonical_json(self.signing_payload())


def generate_keypair() -> tuple[bytes, bytes]:
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    return (
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
        public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
    )


def load_private_key(value: bytes) -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key(value, password=None)
    except (ValueError, TypeError) as exc:
        raise SignatureVerificationError("PRIVATE_KEY_INVALID") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise SignatureVerificationError("PRIVATE_KEY_TYPE_INVALID")
    return key


def load_public_key(value: bytes) -> Ed25519PublicKey:
    try:
        key = serialization.load_pem_public_key(value)
    except (ValueError, TypeError) as exc:
        raise SignatureVerificationError("PUBLIC_KEY_INVALID") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise SignatureVerificationError("PUBLIC_KEY_TYPE_INVALID")
    return key


def create_signed_bundle(
    policy: PolicyDocument,
    private_key: Ed25519PrivateKey,
    *,
    key_id: str,
    issuer: str,
    expires_at: datetime,
    contract_digest: str | None = None,
    created_at: datetime | None = None,
) -> SignedPolicyBundle:
    created = created_at or datetime.now(UTC)
    policy_digest = sha256(canonical_policy_payload(policy))
    unsigned = SignedPolicyBundle(
        schema_version=1,
        key_id=key_id,
        issuer=issuer,
        created_at=_timestamp(created),
        expires_at=_timestamp(expires_at),
        policy=policy,
        policy_digest=policy_digest,
        contract_digest=contract_digest,
        signature="pending",
    )
    signature = base64.b64encode(private_key.sign(unsigned.signing_bytes())).decode("ascii")
    return unsigned.model_copy(update={"signature": signature})


def bundle_artifact_digest(bundle: SignedPolicyBundle) -> str:
    return sha256({**bundle.signing_payload(), "signature": bundle.signature})


def verify_bundle(
    bundle: SignedPolicyBundle,
    public_key: Ed25519PublicKey,
    *,
    now: datetime | None = None,
) -> None:
    current = now or datetime.now(UTC)
    try:
        created = _parse_timestamp(bundle.created_at)
        expires = _parse_timestamp(bundle.expires_at)
    except ValueError as exc:
        raise SignatureVerificationError("BUNDLE_TIMESTAMP_INVALID") from exc
    if expires <= created:
        raise SignatureVerificationError("BUNDLE_EXPIRY_INVALID")
    if current < created:
        raise SignatureVerificationError("BUNDLE_NOT_YET_VALID")
    if current >= expires:
        raise SignatureVerificationError("BUNDLE_EXPIRED")
    if sha256(canonical_policy_payload(bundle.policy)) != bundle.policy_digest:
        raise SignatureVerificationError("POLICY_DIGEST_MISMATCH")
    try:
        signature = base64.b64decode(bundle.signature, validate=True)
        public_key.verify(signature, bundle.signing_bytes())
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise SignatureVerificationError("SIGNATURE_INVALID") from exc


def _timestamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _parse_timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include timezone")
    return parsed.astimezone(UTC)
