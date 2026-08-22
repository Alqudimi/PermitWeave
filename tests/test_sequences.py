from pathlib import Path

from click.testing import CliRunner

from permitweave.adapters.policy_loader import load_policy
from permitweave.adapters.sequence_loader import load_sequence
from permitweave.application.engine import compile_policy
from permitweave.application.sequences import simulate_sequence
from permitweave.domain.integrity import sha256
from permitweave.domain.sequences import SequenceStatus
from permitweave.interfaces.cli import main

ROOT = Path(__file__).parents[1]


def test_sequence_blocks_second_matching_call_and_is_deterministic() -> None:
    policy = compile_policy(load_policy(ROOT / "examples/session-policy.yml"))
    sequence = load_sequence(ROOT / "examples/session-sequence.yml")
    first = simulate_sequence(policy, sequence)
    second = simulate_sequence(policy, sequence)

    assert first.model_dump() == second.model_dump()
    assert first.unsigned_payload()["records"][1]["status"] == "BLOCKED"
    assert first.report_digest == sha256(first.unsigned_payload())
    assert first.total == 3
    assert first.accepted == 2
    assert first.blocked == 1
    assert first.first_blocked_position == 2
    assert first.records[0].status is SequenceStatus.ACCEPTED
    assert first.records[0].session_rule_counts == {"allow-read-once": 1}
    assert first.records[1].reason_code == "SESSION_CALL_LIMIT"
    assert first.records[1].session_rule_counts == {"allow-read-once": 1}


def test_sequence_cli_fail_on_block_writes_report(tmp_path: Path) -> None:
    runner = CliRunner()
    output = tmp_path / "sequence.json"
    result = runner.invoke(
        main,
        [
            "sequence",
            str(ROOT / "examples/session-policy.yml"),
            str(ROOT / "examples/session-sequence.yml"),
            "--output",
            str(output),
            "--fail-on-block",
        ],
    )
    assert result.exit_code == 1
    assert output.is_file()
    assert '"first_blocked_position": 2' in output.read_text()


def test_sequence_cli_succeeds_without_block_gate() -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "sequence",
            str(ROOT / "examples/session-policy.yml"),
            str(ROOT / "examples/session-sequence.yml"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert '"blocked": 1' in result.output
