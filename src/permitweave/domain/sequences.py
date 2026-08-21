from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from permitweave.domain.models import DecisionEffect, ToolCallRequest


class SequenceStatus(StrEnum):
    ACCEPTED = "ACCEPTED"
    BLOCKED = "BLOCKED"


class SessionSequence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: int = Field(ge=1, le=1)
    name: str = Field(min_length=1, max_length=128)
    requests: list[ToolCallRequest] = Field(min_length=1, max_length=10000)


class SequenceRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    position: int = Field(ge=1)
    request_id: str
    tool: str
    status: SequenceStatus
    effect: DecisionEffect
    reason_code: str
    matched_rule_ids: tuple[str, ...] = ()
    session_rule_counts: dict[str, int] = Field(default_factory=dict)


class SequenceReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: int = Field(ge=1, le=1)
    sequence_name: str
    policy_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    total: int = Field(ge=0)
    accepted: int = Field(ge=0)
    blocked: int = Field(ge=0)
    first_blocked_position: int | None = Field(default=None, ge=1)
    records: list[SequenceRecord]
    report_digest: str = Field(pattern=r"^[a-f0-9]{64}$")

    def unsigned_payload(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude={"report_digest"})
