from __future__ import annotations

import json

from permitweave.application.engine import CompiledPolicy
from permitweave.application.service import evaluate
from permitweave.domain.contracts import ContractTestReport, ContractTestResult, PolicyTestSuite
from permitweave.domain.models import ToolCallRequest


def run_contract_tests(policy: CompiledPolicy, suite: PolicyTestSuite) -> ContractTestReport:
    results: list[ContractTestResult] = []
    for case in suite.cases:
        request = ToolCallRequest(
            request_id=f"policy-test:{case.id}",
            actor=case.actor,
            tool=case.tool,
            arguments=case.arguments,
            capabilities=frozenset(case.capabilities),
            side_effect=case.side_effect,
            correlation_id=case.correlation_id,
        )
        decision = evaluate(policy, request)
        effect_ok = decision.effect is case.expected_effect
        reason_ok = (
            case.expected_reason_code is None or decision.reason_code == case.expected_reason_code
        )
        rules_ok = not case.expected_rule_ids or decision.matched_rule_ids == case.expected_rule_ids
        passed = effect_ok and reason_ok and rules_ok
        mismatches: list[str] = []
        if not effect_ok:
            mismatches.append(f"effect expected {case.expected_effect} got {decision.effect}")
        if not reason_ok:
            mismatches.append(
                f"reason expected {case.expected_reason_code} got {decision.reason_code}"
            )
        if not rules_ok:
            mismatches.append(
                f"rules expected {case.expected_rule_ids} got {decision.matched_rule_ids}"
            )
        results.append(
            ContractTestResult(
                case_id=case.id,
                passed=passed,
                actual_effect=decision.effect,
                expected_effect=case.expected_effect,
                actual_reason_code=decision.reason_code,
                expected_reason_code=case.expected_reason_code,
                actual_rule_ids=decision.matched_rule_ids,
                expected_rule_ids=case.expected_rule_ids,
                message="PASS" if passed else "; ".join(mismatches),
            )
        )
    passed_count = sum(result.passed for result in results)
    return ContractTestReport(
        suite_name=suite.name,
        policy_digest=policy.digest,
        total=len(results),
        passed=passed_count,
        failed=len(results) - passed_count,
        results=results,
    )


def report_as_junit(report: ContractTestReport) -> str:
    cases = "".join(
        f'<testcase classname="{_xml_escape(report.suite_name)}" '
        f'name="{_xml_escape(result.case_id)}">'
        + (f'<failure message="{_xml_escape(result.message)}" />' if not result.passed else "")
        + "</testcase>"
        for result in report.results
    )
    return (
        f'<testsuite name="{_xml_escape(report.suite_name)}" tests="{report.total}" '
        f'failures="{report.failed}">{cases}</testsuite>'
    )


def report_as_json(report: ContractTestReport) -> str:
    return json.dumps(report.model_dump(mode="json"), ensure_ascii=False, indent=2)


def _xml_escape(value: str) -> str:
    return (
        value.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")
    )
