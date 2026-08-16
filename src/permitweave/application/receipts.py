from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from permitweave.domain.integrity import canonical_json, sha256
from permitweave.domain.models import Decision, Receipt, ToolCallRequest

_SECRET_WORDS = {"password", "passwd", "token", "secret", "api_key", "authorization", "cookie"}


def redact(value: Any, explicit_fields: frozenset[str] = frozenset(), *, key: str = "") -> Any:
    lowered = key.lower()
    if lowered in explicit_fields or any(word in lowered for word in _SECRET_WORDS):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(k): redact(v, explicit_fields, key=str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(item, explicit_fields, key=key) for item in value]
    return value


class ReceiptChain:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _previous_digest(self) -> str | None:
        if not self.path.exists():
            return None
        last = ""
        with self.path.open(encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    last = line
        return json.loads(last)["receipt_digest"] if last else None

    def append(
        self, request: ToolCallRequest, decision: Decision, fields: frozenset[str]
    ) -> Receipt:
        previous = self._previous_digest()
        body = {
            "receipt_id": decision.receipt_id,
            "previous_digest": previous,
            "request": redact(request.model_dump(mode="json"), fields),
            "decision": decision.model_dump(mode="json", exclude={"receipt_digest"}),
            "policy_digest": decision.policy_digest,
        }
        digest = sha256(body)
        receipt = Receipt(**body, receipt_digest=digest)
        with self.path.open("ab") as handle:
            handle.write(canonical_json(receipt.model_dump(mode="json")) + b"\n")
        return receipt

    def verify(self) -> tuple[bool, str]:
        if not self.path.exists():
            return True, "EMPTY_CHAIN"
        previous = None
        with self.path.open(encoding="utf-8") as handle:
            for number, line in enumerate(handle, start=1):
                record = json.loads(line)
                expected = record.pop("receipt_digest")
                if record.get("previous_digest") != previous:
                    return False, f"CHAIN_LINK_MISMATCH:{number}"
                if sha256(record) != expected:
                    return False, f"DIGEST_MISMATCH:{number}"
                previous = expected
        return True, "CHAIN_VALID"
