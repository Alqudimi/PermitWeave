import hashlib
import json
from typing import Any

from permitweave.domain.models import PolicyDocument


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )


def canonical_policy_payload(document: PolicyDocument) -> dict[str, Any]:
    payload = document.model_dump(mode="json")
    payload["redacted_fields"] = sorted(payload["redacted_fields"])
    for rule in payload["rules"]:
        for field in ("actors", "tools", "required_capabilities", "side_effects"):
            rule[field] = sorted(rule[field])
    return payload


def sha256(value: Any) -> str:
    payload = value if isinstance(value, bytes) else canonical_json(value)
    return hashlib.sha256(payload).hexdigest()
