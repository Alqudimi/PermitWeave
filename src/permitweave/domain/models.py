from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class SideEffect(StrEnum):
    PURE = "PURE"
    WORKSPACE_WRITE = "WORKSPACE_WRITE"
    EXTERNAL_WRITE = "EXTERNAL_WRITE"
    DESTRUCTIVE = "DESTRUCTIVE"


class DecisionEffect(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class ToolCallRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str = Field(min_length=1, max_length=128)
    actor: str = Field(min_length=1, max_length=128)
    tool: str = Field(min_length=1, max_length=256, pattern=r"^[A-Za-z0-9_.:/-]+$")
    arguments: dict[str, Any] = Field(default_factory=dict)
    capabilities: frozenset[str] = frozenset()
    side_effect: SideEffect = SideEffect.PURE
    correlation_id: str = Field(min_length=1, max_length=128)

    @field_validator("capabilities", mode="before")
    @classmethod
    def normalize_capabilities(cls, value: Any) -> frozenset[str]:
        if value is None:
            return frozenset()
        if not isinstance(value, (list, set, frozenset, tuple)):
            raise ValueError("capabilities must be a list of strings")
        values = frozenset(str(item) for item in value)
        if any(not item or len(item) > 128 for item in values):
            raise ValueError("capability names must be non-empty and at most 128 characters")
        return values


class PolicyRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")
    effect: DecisionEffect
    actors: frozenset[str] = frozenset()
    tools: frozenset[str] = frozenset()
    required_capabilities: frozenset[str] = frozenset()
    side_effects: frozenset[SideEffect] = frozenset()
    approval_group: str | None = Field(default=None, max_length=128)
    reason: str = Field(min_length=1, max_length=500)
    max_calls_per_session: int | None = Field(default=None, ge=1, le=100000)

    @field_validator("actors", "tools", "required_capabilities", mode="before")
    @classmethod
    def normalize_sets(cls, value: Any) -> frozenset[str]:
        if value is None:
            return frozenset()
        if not isinstance(value, (list, set, frozenset, tuple)):
            raise ValueError("selector must be a list of strings")
        return frozenset(str(item) for item in value)


class PolicyDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: int = Field(ge=1, le=1)
    default_effect: DecisionEffect = DecisionEffect.DENY
    rules: list[PolicyRule] = Field(min_length=1, max_length=500)
    redacted_fields: frozenset[str] = frozenset()

    @field_validator("redacted_fields", mode="before")
    @classmethod
    def normalize_redacted_fields(cls, value: Any) -> frozenset[str]:
        if value is None:
            return frozenset()
        if not isinstance(value, (list, set, frozenset, tuple)):
            raise ValueError("redacted_fields must be a list of strings")
        return frozenset(str(item).lower() for item in value)


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str
    effect: DecisionEffect
    reason_code: str
    explanation: str
    matched_rule_ids: tuple[str, ...] = ()
    policy_digest: str
    receipt_id: str
    receipt_digest: str | None = None


class Receipt(BaseModel):
    model_config = ConfigDict(extra="forbid")

    receipt_id: str
    previous_digest: str | None = None
    request: dict[str, Any]
    decision: dict[str, Any]
    policy_digest: str
    receipt_digest: str
