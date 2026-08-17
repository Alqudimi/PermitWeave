from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from permitweave.domain.models import DecisionEffect, SideEffect


class PolicyTestCase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")
    actor: str = Field(min_length=1, max_length=128)
    tool: str = Field(min_length=1, max_length=256)
    arguments: dict[str, Any] = Field(default_factory=dict)
    capabilities: list[str] = Field(default_factory=list, max_length=100)
    side_effect: SideEffect = SideEffect.PURE
    expected_effect: DecisionEffect
    expected_reason_code: str | None = Field(default=None, max_length=128)
    expected_rule_ids: tuple[str, ...] = ()
    correlation_id: str = Field(default="policy-test", max_length=128)


class PolicyTestSuite(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: int = Field(ge=1, le=1)
    name: str = Field(min_length=1, max_length=128)
    cases: list[PolicyTestCase] = Field(min_length=1, max_length=1000)


class ContractTestResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    passed: bool
    actual_effect: DecisionEffect
    expected_effect: DecisionEffect
    actual_reason_code: str
    expected_reason_code: str | None = None
    actual_rule_ids: tuple[str, ...] = ()
    expected_rule_ids: tuple[str, ...] = ()
    message: str


class ContractTestReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    suite_name: str
    policy_digest: str
    total: int
    passed: int
    failed: int
    results: list[ContractTestResult]

    @property
    def is_success(self) -> bool:
        return self.failed == 0
