from __future__ import annotations

import uuid

from permitweave.application.engine import CompiledPolicy, decide
from permitweave.domain.models import Decision, ToolCallRequest


def evaluate(policy: CompiledPolicy, request: ToolCallRequest) -> Decision:
    effect, reason_code, explanation, matched = decide(policy, request)
    return Decision(
        request_id=request.request_id,
        effect=effect,
        reason_code=reason_code,
        explanation=explanation,
        matched_rule_ids=matched,
        policy_digest=policy.digest,
        receipt_id=str(uuid.uuid4()),
    )
