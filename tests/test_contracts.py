from pathlib import Path

from permitweave.adapters.contract_loader import load_contract_suite
from permitweave.adapters.policy_loader import load_policy
from permitweave.application.contracts import report_as_junit, run_contract_tests
from permitweave.application.engine import compile_policy
from permitweave.domain.contracts import PolicyTestSuite

ROOT = Path(__file__).parents[1]


def test_contract_suite_passes() -> None:
    policy = compile_policy(load_policy(ROOT / "examples/policy.yml"))
    suite = load_contract_suite(ROOT / "examples/policy-tests.yml")
    report = run_contract_tests(policy, suite)
    assert report.is_success
    assert report.total == 4
    assert report.failed == 0


def test_contract_suite_reports_mismatch() -> None:
    policy = compile_policy(load_policy(ROOT / "examples/policy.yml"))
    suite = PolicyTestSuite(
        schema_version=1,
        name="regression",
        cases=[
            {
                "id": "wrong-expectation",
                "actor": "developer-agent",
                "tool": "unknown_tool",
                "expected_effect": "ALLOW",
            }
        ],
    )
    report = run_contract_tests(policy, suite)
    assert not report.is_success
    assert report.failed == 1
    assert "effect expected ALLOW got DENY" in report.results[0].message
    assert "<failure" in report_as_junit(report)
