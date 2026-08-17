from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict

from permitweave.adapters.policy_loader import load_policy
from permitweave.application.engine import compile_policy
from permitweave.application.receipts import ReceiptChain
from permitweave.application.service import evaluate
from permitweave.domain.models import Decision, ToolCallRequest


class ErrorBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str
    message: str


def create_app(policy_path: Path, receipt_path: Path) -> FastAPI:
    app = FastAPI(title="PermitWeave", version="0.2.0")
    chain = ReceiptChain(receipt_path)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/policies/validate")
    def validate_policy() -> dict[str, str]:
        try:
            compiled = compile_policy(load_policy(policy_path))
        except ValueError as exc:
            raise HTTPException(
                status_code=422, detail={"code": str(exc), "message": "Invalid policy"}
            ) from exc
        return {"status": "valid", "policy_digest": compiled.digest}

    @app.post("/v1/decisions/explain", response_model=Decision)
    def explain_decision(request: ToolCallRequest) -> Decision:
        try:
            compiled = compile_policy(load_policy(policy_path))
            return evaluate(compiled, request)
        except ValueError as exc:
            raise HTTPException(
                status_code=422, detail={"code": str(exc), "message": "Request rejected"}
            ) from exc

    @app.post("/v1/decisions", response_model=Decision)
    def decision(request: ToolCallRequest) -> Decision:
        try:
            compiled = compile_policy(load_policy(policy_path))
            result = evaluate(compiled, request)
            receipt = chain.append(request, result, compiled.document.redacted_fields)
            return result.model_copy(update={"receipt_digest": receipt.receipt_digest})
        except ValueError as exc:
            raise HTTPException(
                status_code=422, detail={"code": str(exc), "message": "Request rejected"}
            ) from exc

    @app.get("/v1/receipts/verify")
    def verify_receipts() -> dict[str, Any]:
        valid, reason = chain.verify()
        return {"valid": valid, "reason": reason}

    return app
