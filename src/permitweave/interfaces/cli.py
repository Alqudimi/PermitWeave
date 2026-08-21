from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import click
import uvicorn

from permitweave.adapters.bundle_loader import load_bundle
from permitweave.adapters.contract_loader import load_contract_suite
from permitweave.adapters.evidence_loader import (
    load_contract_report,
    load_evidence_pack,
    load_receipts,
)
from permitweave.adapters.impact_loader import load_impact_corpus
from permitweave.adapters.policy_loader import load_policy
from permitweave.adapters.sequence_loader import load_sequence
from permitweave.application.contracts import report_as_json, report_as_junit, run_contract_tests
from permitweave.application.engine import compile_policy
from permitweave.application.impact import analyze_impact, forbidden_changes
from permitweave.application.receipts import ReceiptChain
from permitweave.application.sequences import simulate_sequence
from permitweave.application.service import evaluate
from permitweave.domain.evidence import create_evidence_pack
from permitweave.domain.impact import ImpactClass
from permitweave.domain.models import ToolCallRequest
from permitweave.domain.signing import (
    SignatureVerificationError,
    create_signed_bundle,
    generate_keypair,
    load_private_key,
    load_public_key,
    verify_bundle,
)
from permitweave.interfaces.api import create_app


@click.group()
def main() -> None:
    """PermitWeave: explainable runtime policy decisions for tool calls."""


@main.command()
@click.argument("policy", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def validate(policy: Path) -> None:
    """Validate and digest a policy document."""
    compiled = compile_policy(load_policy(policy))
    click.echo(json.dumps({"status": "valid", "policy_digest": compiled.digest}, indent=2))


@main.command()
@click.argument("policy", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("request", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--receipts",
    type=click.Path(path_type=Path),
    default=Path(".permitweave/receipts.jsonl"),
    show_default=True,
)
def decide_command(policy: Path, request: Path, receipts: Path) -> None:
    """Evaluate REQUEST against POLICY and append a redacted receipt."""
    compiled = compile_policy(load_policy(policy))
    payload: Any = json.loads(request.read_text(encoding="utf-8"))
    tool_request = ToolCallRequest.model_validate(payload)
    result = evaluate(compiled, tool_request)
    receipt = ReceiptChain(receipts).append(tool_request, result, compiled.document.redacted_fields)
    click.echo(
        json.dumps(
            result.model_copy(update={"receipt_digest": receipt.receipt_digest}).model_dump(
                mode="json"
            ),
            indent=2,
        )
    )


@main.command()
@click.argument("policy", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("request", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def explain(policy: Path, request: Path) -> None:
    """Explain a decision without writing a receipt or executing a tool."""
    compiled = compile_policy(load_policy(policy))
    payload: Any = json.loads(request.read_text(encoding="utf-8"))
    result = evaluate(compiled, ToolCallRequest.model_validate(payload))
    click.echo(json.dumps(result.model_dump(mode="json"), indent=2))


@main.command("test-policy")
@click.argument("policy", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("suite", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["json", "junit"]),
    default="json",
    show_default=True,
)
@click.option("--output", type=click.Path(path_type=Path), default=None)
def test_policy(policy: Path, suite: Path, output_format: str, output: Path | None) -> None:
    """Run deterministic policy contract tests for CI."""
    report = run_contract_tests(compile_policy(load_policy(policy)), load_contract_suite(suite))
    rendered = report_as_junit(report) if output_format == "junit" else report_as_json(report)
    if output:
        output.write_text(rendered + "\n", encoding="utf-8")
    else:
        click.echo(rendered)
    if not report.is_success:
        raise click.exceptions.Exit(1)


@main.command("keygen")
@click.option("--private-key", type=click.Path(path_type=Path), required=True)
@click.option("--public-key", type=click.Path(path_type=Path), required=True)
def keygen(private_key: Path, public_key: Path) -> None:
    """Generate an Ed25519 keypair for local policy signing."""
    private_bytes, public_bytes = generate_keypair()
    private_key.parent.mkdir(parents=True, exist_ok=True)
    public_key.parent.mkdir(parents=True, exist_ok=True)
    private_key.write_bytes(private_bytes)
    public_key.write_bytes(public_bytes)
    click.echo(json.dumps({"private_key": str(private_key), "public_key": str(public_key)}))


@main.command("sign-policy")
@click.argument("policy", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("output", type=click.Path(path_type=Path))
@click.option(
    "--private-key", type=click.Path(exists=True, dir_okay=False, path_type=Path), required=True
)
@click.option("--key-id", required=True)
@click.option("--issuer", required=True)
@click.option(
    "--expires-at",
    required=True,
    help="UTC ISO-8601 timestamp, for example 2030-01-01T00:00:00Z.",
)
@click.option("--contract-digest", default=None)
def sign_policy(
    policy: Path,
    output: Path,
    private_key: Path,
    key_id: str,
    issuer: str,
    expires_at: str,
    contract_digest: str | None,
) -> None:
    """Sign a policy document into a portable JSON bundle."""
    try:
        expiry = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        if expiry.tzinfo is None:
            raise ValueError("EXPIRES_AT_TIMEZONE_REQUIRED")
        bundle = create_signed_bundle(
            load_policy(policy),
            load_private_key(private_key.read_bytes()),
            key_id=key_id,
            issuer=issuer,
            expires_at=expiry.astimezone(UTC),
            contract_digest=contract_digest,
        )
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(bundle.model_dump_json(indent=2) + "\n", encoding="utf-8")
        click.echo(json.dumps({"status": "signed", "policy_digest": bundle.policy_digest}))
    except (OSError, ValueError, SignatureVerificationError) as exc:
        raise click.ClickException(str(exc)) from exc


@main.command("verify-bundle")
@click.argument("bundle", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--public-key", type=click.Path(exists=True, dir_okay=False, path_type=Path), required=True
)
def verify_signed_bundle(bundle: Path, public_key: Path) -> None:
    """Verify a signed policy bundle before it is trusted."""
    try:
        loaded = load_bundle(bundle)
        verify_bundle(loaded, load_public_key(public_key.read_bytes()))
    except (OSError, ValueError, SignatureVerificationError) as exc:
        click.echo(json.dumps({"valid": False, "reason": str(exc)}), err=True)
        raise click.exceptions.Exit(2) from exc
    click.echo(
        json.dumps({"valid": True, "key_id": loaded.key_id, "policy_digest": loaded.policy_digest})
    )


@main.command("decide-bundle")
@click.argument("bundle", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("request", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--public-key", type=click.Path(exists=True, dir_okay=False, path_type=Path), required=True
)
@click.option(
    "--receipts",
    type=click.Path(path_type=Path),
    default=Path(".permitweave/receipts.jsonl"),
    show_default=True,
)
def decide_bundle(bundle: Path, request: Path, public_key: Path, receipts: Path) -> None:
    """Verify a signed bundle, then evaluate REQUEST and append a receipt."""
    try:
        loaded = load_bundle(bundle)
        verify_bundle(loaded, load_public_key(public_key.read_bytes()))
        compiled = compile_policy(loaded.policy)
        payload: Any = json.loads(request.read_text(encoding="utf-8"))
        tool_request = ToolCallRequest.model_validate(payload)
        result = evaluate(compiled, tool_request)
        receipt = ReceiptChain(receipts).append(
            tool_request, result, compiled.document.redacted_fields
        )
    except (OSError, ValueError, SignatureVerificationError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(
        json.dumps(
            result.model_copy(update={"receipt_digest": receipt.receipt_digest}).model_dump(
                mode="json"
            ),
            indent=2,
        )
    )


@main.command("sequence")
@click.argument("policy", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("sequence", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--output", type=click.Path(path_type=Path), default=None)
@click.option(
    "--fail-on-block", is_flag=True, help="Exit with code 1 when a session call is blocked."
)
def sequence(
    policy: Path,
    sequence: Path,
    output: Path | None,
    fail_on_block: bool,
) -> None:
    """Simulate an ordered session and enforce per-rule call limits."""
    try:
        report = simulate_sequence(compile_policy(load_policy(policy)), load_sequence(sequence))
        rendered = report.model_dump_json(indent=2)
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered + "\n", encoding="utf-8")
        else:
            click.echo(rendered)
    except (OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    if fail_on_block and report.blocked:
        raise click.exceptions.Exit(1)


@main.command("impact")
@click.argument("baseline", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("candidate", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("corpus", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--output", type=click.Path(path_type=Path), default=None)
@click.option(
    "--fail-on",
    multiple=True,
    type=click.Choice(
        [impact.value for impact in ImpactClass if impact is not ImpactClass.UNCHANGED]
    ),
    help="Fail with exit code 1 when this impact class appears; repeatable.",
)
def impact(
    baseline: Path,
    candidate: Path,
    corpus: Path,
    output: Path | None,
    fail_on: tuple[str, ...],
) -> None:
    """Compare authorization behavior between two policies over a request corpus."""
    try:
        report = analyze_impact(
            compile_policy(load_policy(baseline)),
            compile_policy(load_policy(candidate)),
            load_impact_corpus(corpus),
        )
        rendered = report.model_dump_json(indent=2)
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered + "\n", encoding="utf-8")
        else:
            click.echo(rendered)
        forbidden = forbidden_changes(report, {ImpactClass(value) for value in fail_on})
    except (OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    if forbidden:
        raise click.exceptions.Exit(1)


@main.command("evidence")
@click.argument("bundle", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("output", type=click.Path(path_type=Path))
@click.option(
    "--public-key", type=click.Path(exists=True, dir_okay=False, path_type=Path), required=True
)
@click.option("--contract-report", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--receipts", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--generated-at", default=None, help="UTC ISO-8601 timestamp for reproducible output."
)
def evidence(
    bundle: Path,
    output: Path,
    public_key: Path,
    contract_report: Path | None,
    receipts: Path | None,
    generated_at: str | None,
) -> None:
    """Create a portable evidence pack from verified policy artifacts."""
    try:
        loaded_bundle = load_bundle(bundle)
        verify_bundle(loaded_bundle, load_public_key(public_key.read_bytes()))
        report = load_contract_report(contract_report) if contract_report else None
        records = load_receipts(receipts) if receipts else []
        chain_valid, chain_reason = ReceiptChain(receipts).verify() if receipts else (None, None)
        generated = (
            datetime.fromisoformat(generated_at.replace("Z", "+00:00")) if generated_at else None
        )
        if generated is not None and generated.tzinfo is None:
            raise ValueError("GENERATED_AT_TIMEZONE_REQUIRED")
        pack = create_evidence_pack(
            loaded_bundle,
            contract_report=report,
            receipt_chain_valid=chain_valid,
            receipt_chain_reason=chain_reason,
            receipt_records=records,
            generated_at=generated,
        )
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(pack.model_dump_json(indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, SignatureVerificationError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(
        json.dumps(
            {"status": "created", "pack_digest": pack.pack_digest, "output": str(output)},
            indent=2,
        )
    )


@main.command("verify-evidence")
@click.argument("pack", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def verify_evidence(pack: Path) -> None:
    """Verify the integrity of an evidence pack without executing tools."""
    try:
        loaded = load_evidence_pack(pack)
    except (OSError, ValueError) as exc:
        click.echo(json.dumps({"valid": False, "reason": str(exc)}), err=True)
        raise click.exceptions.Exit(2) from exc
    if not loaded.verify_digest():
        click.echo(json.dumps({"valid": False, "reason": "PACK_DIGEST_MISMATCH"}), err=True)
        raise click.exceptions.Exit(2)
    click.echo(json.dumps({"valid": True, "pack_digest": loaded.pack_digest}))


@main.command("verify-receipts")
@click.argument("receipts", type=click.Path(path_type=Path))
def verify_receipts(receipts: Path) -> None:
    """Verify the append-only receipt chain."""
    valid, reason = ReceiptChain(receipts).verify()
    click.echo(json.dumps({"valid": valid, "reason": reason}, indent=2))
    if not valid:
        raise click.exceptions.Exit(2)


@main.command()
@click.argument("policy", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8787, show_default=True, type=int)
@click.option(
    "--receipts",
    type=click.Path(path_type=Path),
    default=Path(".permitweave/receipts.jsonl"),
    show_default=True,
)
def serve(policy: Path, host: str, port: int, receipts: Path) -> None:
    """Run the local policy gateway."""
    uvicorn.run(create_app(policy, receipts), host=host, port=port, log_level="info")
