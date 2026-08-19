from datetime import UTC, datetime
from pathlib import Path

from click.testing import CliRunner

from permitweave.adapters.contract_loader import load_contract_suite
from permitweave.adapters.evidence_loader import load_contract_report, load_receipts
from permitweave.adapters.policy_loader import load_policy
from permitweave.application.contracts import run_contract_tests
from permitweave.application.engine import compile_policy
from permitweave.application.receipts import ReceiptChain
from permitweave.domain.evidence import create_evidence_pack
from permitweave.domain.models import ToolCallRequest
from permitweave.domain.signing import create_signed_bundle, generate_keypair, load_private_key
from permitweave.interfaces.cli import main

ROOT = Path(__file__).parents[1]
GENERATED = datetime(2026, 8, 19, 12, 0, tzinfo=UTC)


def _bundle():
    private_bytes, public_bytes = generate_keypair()
    bundle = create_signed_bundle(
        load_policy(ROOT / "examples/policy.yml"),
        load_private_key(private_bytes),
        key_id="evidence-test",
        issuer="test-suite",
        created_at=datetime(2026, 8, 19, 10, 0, tzinfo=UTC),
        expires_at=datetime(2030, 1, 1, tzinfo=UTC),
    )
    return bundle, public_bytes


def _artifacts(tmp_path: Path):
    bundle, public_bytes = _bundle()
    compiled = compile_policy(bundle.policy)
    request = ToolCallRequest.model_validate(
        __import__("json").loads((ROOT / "examples/read-request.json").read_text())
    )
    result = __import__("permitweave.application.service", fromlist=["evaluate"]).evaluate(
        compiled, request
    )
    receipts_path = tmp_path / "receipts.jsonl"
    ReceiptChain(receipts_path).append(request, result, bundle.policy.redacted_fields)
    report = run_contract_tests(compiled, load_contract_suite(ROOT / "examples/policy-tests.yml"))
    return bundle, public_bytes, report, receipts_path


def test_evidence_pack_is_deterministic_and_redacts_decision_surface(tmp_path: Path) -> None:
    bundle, _, report, receipts_path = _artifacts(tmp_path)
    records = load_receipts(receipts_path)
    valid, reason = ReceiptChain(receipts_path).verify()
    first = create_evidence_pack(
        bundle,
        contract_report=report,
        receipt_chain_valid=valid,
        receipt_chain_reason=reason,
        receipt_records=records,
        generated_at=GENERATED,
    )
    second = create_evidence_pack(
        bundle,
        contract_report=report,
        receipt_chain_valid=valid,
        receipt_chain_reason=reason,
        receipt_records=records,
        generated_at=GENERATED,
    )
    assert first.model_dump() == second.model_dump()
    assert first.verify_digest()
    assert first.receipt_count == 1
    assert first.decision_summaries[0]["effect"] == "ALLOW"
    assert "arguments" not in first.decision_summaries[0]


def test_tampered_evidence_pack_fails_digest_check(tmp_path: Path) -> None:
    bundle, _, report, receipts_path = _artifacts(tmp_path)
    valid, reason = ReceiptChain(receipts_path).verify()
    pack = create_evidence_pack(
        bundle,
        contract_report=report,
        receipt_chain_valid=valid,
        receipt_chain_reason=reason,
        receipt_records=load_receipts(receipts_path),
        generated_at=GENERATED,
    )
    tampered = pack.model_copy(update={"contract_status": False})
    assert not tampered.verify_digest()


def test_evidence_cli_creates_and_verifies_pack(tmp_path: Path) -> None:
    runner = CliRunner()
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    bundle_path = tmp_path / "bundle.json"
    report_path = tmp_path / "report.json"
    receipts_path = tmp_path / "receipts.jsonl"
    pack_path = tmp_path / "evidence.json"

    assert (
        runner.invoke(
            main,
            ["keygen", "--private-key", str(private_key), "--public-key", str(public_key)],
        ).exit_code
        == 0
    )
    assert (
        runner.invoke(
            main,
            [
                "sign-policy",
                str(ROOT / "examples/policy.yml"),
                str(bundle_path),
                "--private-key",
                str(private_key),
                "--key-id",
                "evidence-cli",
                "--issuer",
                "test-suite",
                "--expires-at",
                "2030-01-01T00:00:00Z",
            ],
        ).exit_code
        == 0
    )
    assert (
        runner.invoke(
            main,
            [
                "test-policy",
                str(ROOT / "examples/policy.yml"),
                str(ROOT / "examples/policy-tests.yml"),
                "--output",
                str(report_path),
            ],
        ).exit_code
        == 0
    )
    assert (
        runner.invoke(
            main,
            [
                "decide-bundle",
                str(bundle_path),
                str(ROOT / "examples/read-request.json"),
                "--public-key",
                str(public_key),
                "--receipts",
                str(receipts_path),
            ],
        ).exit_code
        == 0
    )
    created = runner.invoke(
        main,
        [
            "evidence",
            str(bundle_path),
            str(pack_path),
            "--public-key",
            str(public_key),
            "--contract-report",
            str(report_path),
            "--receipts",
            str(receipts_path),
            "--generated-at",
            "2026-08-19T12:00:00Z",
        ],
    )
    assert created.exit_code == 0, created.output
    verified = runner.invoke(main, ["verify-evidence", str(pack_path)])
    assert verified.exit_code == 0, verified.output
    assert load_contract_report(report_path).is_success
