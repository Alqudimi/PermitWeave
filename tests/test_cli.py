from pathlib import Path

from click.testing import CliRunner

from permitweave.interfaces.cli import main

ROOT = Path(__file__).parents[1]


def test_cli_validate_and_decide(tmp_path: Path) -> None:
    runner = CliRunner()
    validated = runner.invoke(main, ["validate", str(ROOT / "examples/policy.yml")])
    assert validated.exit_code == 0
    decided = runner.invoke(
        main,
        [
            "decide",
            str(ROOT / "examples/policy.yml"),
            str(ROOT / "examples/read-request.json"),
            "--receipts",
            str(tmp_path / "receipts.jsonl"),
        ],
    )
    assert decided.exit_code == 0
    assert '"effect": "ALLOW"' in decided.output


def test_cli_verify_receipts_returns_nonzero_for_tampering(tmp_path: Path) -> None:
    receipt_path = tmp_path / "receipts.jsonl"
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "decide",
            str(ROOT / "examples/policy.yml"),
            str(ROOT / "examples/read-request.json"),
            "--receipts",
            str(receipt_path),
        ],
    )
    assert result.exit_code == 0
    receipt_path.write_text(receipt_path.read_text().replace("ALLOW", "DENY"), encoding="utf-8")
    verified = runner.invoke(main, ["verify-receipts", str(receipt_path)])
    assert verified.exit_code == 2


def test_cli_explain_and_contract_test() -> None:
    runner = CliRunner()
    explained = runner.invoke(
        main,
        [
            "explain",
            str(ROOT / "examples/policy.yml"),
            str(ROOT / "examples/read-request.json"),
        ],
    )
    assert explained.exit_code == 0
    assert '"receipt_digest": null' in explained.output
    contracts = runner.invoke(
        main,
        [
            "test-policy",
            str(ROOT / "examples/policy.yml"),
            str(ROOT / "examples/policy-tests.yml"),
            "--format",
            "junit",
        ],
    )
    assert contracts.exit_code == 0
    assert '<testsuite name="baseline-policy-contracts"' in contracts.output


def test_cli_missing_policy_fails() -> None:
    result = CliRunner().invoke(main, ["validate", "/missing/policy.yml"])
    assert result.exit_code != 0
