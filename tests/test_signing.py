from datetime import UTC, datetime
from pathlib import Path

import pytest

from permitweave.adapters.policy_loader import load_policy
from permitweave.domain.signing import (
    SignatureVerificationError,
    create_signed_bundle,
    generate_keypair,
    load_private_key,
    load_public_key,
    verify_bundle,
)

ROOT = Path(__file__).parents[1]
NOW = datetime(2026, 8, 18, 12, 0, tzinfo=UTC)


def test_signed_bundle_verifies_and_binds_policy_digest() -> None:
    private_bytes, public_bytes = generate_keypair()
    bundle = create_signed_bundle(
        load_policy(ROOT / "examples/policy.yml"),
        load_private_key(private_bytes),
        key_id="portfolio-dev",
        issuer="permitweave-tests",
        created_at=datetime(2026, 8, 18, 10, 0, tzinfo=UTC),
        expires_at=datetime(2026, 8, 19, 10, 0, tzinfo=UTC),
    )
    verify_bundle(bundle, load_public_key(public_bytes), now=NOW)
    assert bundle.policy_digest
    assert bundle.signature != "pending"


def test_tampering_fails_closed() -> None:
    private_bytes, public_bytes = generate_keypair()
    bundle = create_signed_bundle(
        load_policy(ROOT / "examples/policy.yml"),
        load_private_key(private_bytes),
        key_id="portfolio-dev",
        issuer="permitweave-tests",
        created_at=datetime(2026, 8, 18, 10, 0, tzinfo=UTC),
        expires_at=datetime(2026, 8, 19, 10, 0, tzinfo=UTC),
    )
    tampered = bundle.model_copy(update={"issuer": "attacker"})
    with pytest.raises(SignatureVerificationError, match="SIGNATURE_INVALID"):
        verify_bundle(tampered, load_public_key(public_bytes), now=NOW)


def test_expired_bundle_is_rejected() -> None:
    private_bytes, public_bytes = generate_keypair()
    bundle = create_signed_bundle(
        load_policy(ROOT / "examples/policy.yml"),
        load_private_key(private_bytes),
        key_id="portfolio-dev",
        issuer="permitweave-tests",
        created_at=datetime(2026, 8, 17, 10, 0, tzinfo=UTC),
        expires_at=datetime(2026, 8, 18, 10, 0, tzinfo=UTC),
    )
    with pytest.raises(SignatureVerificationError, match="BUNDLE_EXPIRED"):
        verify_bundle(bundle, load_public_key(public_bytes), now=NOW)


def test_wrong_public_key_is_rejected() -> None:
    private_bytes, public_bytes = generate_keypair()
    _, wrong_public_bytes = generate_keypair()
    bundle = create_signed_bundle(
        load_policy(ROOT / "examples/policy.yml"),
        load_private_key(private_bytes),
        key_id="portfolio-dev",
        issuer="permitweave-tests",
        created_at=datetime(2026, 8, 18, 10, 0, tzinfo=UTC),
        expires_at=datetime(2026, 8, 19, 10, 0, tzinfo=UTC),
    )
    with pytest.raises(SignatureVerificationError, match="SIGNATURE_INVALID"):
        verify_bundle(bundle, load_public_key(wrong_public_bytes), now=NOW)
    verify_bundle(bundle, load_public_key(public_bytes), now=NOW)
