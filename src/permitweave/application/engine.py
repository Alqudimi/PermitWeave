from __future__ import annotations

from dataclasses import dataclass

from permitweave.domain.integrity import canonical_policy_payload, sha256
from permitweave.domain.models import DecisionEffect, PolicyDocument, PolicyRule, ToolCallRequest


@dataclass(frozen=True)
class CompiledPolicy:
    document: PolicyDocument
    digest: str
    rules: tuple[PolicyRule, ...]


def compile_policy(document: PolicyDocument) -> CompiledPolicy:
    ids = [rule.id for rule in document.rules]
    if len(ids) != len(set(ids)):
        raise ValueError("POLICY_DUPLICATE_RULE_ID")
    payload = canonical_policy_payload(document)
    return CompiledPolicy(document=document, digest=sha256(payload), rules=tuple(document.rules))


def _matches(rule: PolicyRule, request: ToolCallRequest) -> bool:
    if rule.actors and request.actor not in rule.actors:
        return False
    if rule.tools and request.tool not in rule.tools:
        return False
    if rule.required_capabilities and not rule.required_capabilities.issubset(request.capabilities):
        return False
    if rule.side_effects and request.side_effect not in rule.side_effects:
        return False
    return True


def decide(
    policy: CompiledPolicy, request: ToolCallRequest
) -> tuple[DecisionEffect, str, str, tuple[str, ...]]:
    matches = tuple(rule for rule in policy.rules if _matches(rule, request))
    if matches:
        selected = matches[0]
        code = f"RULE_{selected.effect.value}"
        if selected.effect is DecisionEffect.REQUIRE_APPROVAL and not selected.approval_group:
            raise ValueError("POLICY_APPROVAL_GROUP_REQUIRED")
        explanation = selected.reason
        return selected.effect, code, explanation, tuple(rule.id for rule in matches)
    return (
        policy.document.default_effect,
        f"DEFAULT_{policy.document.default_effect.value}",
        "No policy rule matched",
        (),
    )
