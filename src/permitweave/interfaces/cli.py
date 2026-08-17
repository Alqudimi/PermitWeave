from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import click
import uvicorn

from permitweave.adapters.contract_loader import load_contract_suite
from permitweave.adapters.policy_loader import load_policy
from permitweave.application.contracts import report_as_json, report_as_junit, run_contract_tests
from permitweave.application.engine import compile_policy
from permitweave.application.receipts import ReceiptChain
from permitweave.application.service import evaluate
from permitweave.domain.models import ToolCallRequest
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
        output.write_text(rendered + "\\n", encoding="utf-8")
    else:
        click.echo(rendered)
    if not report.is_success:
        raise click.exceptions.Exit(1)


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
