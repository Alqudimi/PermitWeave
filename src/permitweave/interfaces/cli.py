from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import click
import uvicorn

from permitweave.adapters.policy_loader import load_policy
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
