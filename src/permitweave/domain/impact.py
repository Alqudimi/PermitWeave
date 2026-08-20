from __future__ import annotations

from collections.abc import Callable
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from permitweave.domain.models import DecisionEffect, ToolCallRequest


class ImpactClass(StrEnum):
    UNCHANGED = "UNCHANGED"
    NEWLY_ALLOWED = "NEWLY_ALLOWED"
    NEWLY_DENIED = "NEWLY_DENIED"
    APPROVAL_CHANGED = "APPROVAL_CHANGED"
    REASON_CHANGED = "REASON_CHANGED"
    RULE_MATCH_CHANGED = "RULE_MATCH_CHANGED"


class ImpactRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")
    request: ToolCallRequest


class ImpactCorpus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: int = Field(ge=1, le=1)
    name: str = Field(min_length=1, max_length=128)
    requests: list[ImpactRequest] = Field(min_length=1, max_length=10000)


class ImpactRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str
    impact_class: ImpactClass
    baseline_effect: DecisionEffect
    candidate_effect: DecisionEffect
    baseline_reason_code: str
    candidate_reason_code: str
    baseline_rule_ids: tuple[str, ...] = ()
    candidate_rule_ids: tuple[str, ...] = ()


class ImpactReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: int = Field(ge=1, le=1)
    corpus_name: str
    baseline_policy_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    candidate_policy_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    total: int = Field(ge=0)
    counts: dict[ImpactClass, int]
    records: list[ImpactRecord]
    report_digest: str = Field(pattern=r"^[a-f0-9]{64}$")

    def unsigned_payload(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude={"report_digest"})

    def verify_digest(self, digest_fn: Callable[[Any], str]) -> bool:
        calculated: str = digest_fn(self.unsigned_payload())
        return calculated == self.report_digest

    @property
    def has_changes(self) -> bool:
        return any(record.impact_class is not ImpactClass.UNCHANGED for record in self.records)
