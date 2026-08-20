from pathlib import Path

from click.testing import CliRunner

from permitweave.adapters.impact_loader import load_impact_corpus
from permitweave.adapters.policy_loader import load_policy
from permitweave.application.engine import compile_policy
from permitweave.application.impact import analyze_impact
from permitweave.domain.impact import ImpactClass
from permitweave.domain.integrity import sha256
from permitweave.interfaces.cli import main

ROOT = Path(__file__).parents[1]


def test_impact_report_classifies_behavioral_changes_deterministically() -> None:
    corpus = load_impact_corpus(ROOT / "examples/impact-corpus.yml")
    baseline = compile_policy(load_policy(ROOT / "examples/policy.yml"))
    candidate = compile_policy(load_policy(ROOT / "examples/policy-candidate.yml"))
    first = analyze_impact(baseline, candidate, corpus)
    second = analyze_impact(baseline, candidate, corpus)

    assert first.model_dump() == second.model_dump()
    assert first.verify_digest(sha256)
    assert [record.request_id for record in first.records] == [
        "repository-read",
        "release-publish",
        "destructive-cleanup",
        "unknown-tool",
    ]
    assert first.counts[ImpactClass.UNCHANGED] == 2
    assert first.counts[ImpactClass.NEWLY_ALLOWED] == 2
    assert first.counts[ImpactClass.REASON_CHANGED] == 0


def test_impact_cli_can_fail_on_newly_allowed(tmp_path: Path) -> None:
    runner = CliRunner()
    output = tmp_path / "impact.json"
    result = runner.invoke(
        main,
        [
            "impact",
            str(ROOT / "examples/policy.yml"),
            str(ROOT / "examples/policy-candidate.yml"),
            str(ROOT / "examples/impact-corpus.yml"),
            "--output",
            str(output),
            "--fail-on",
            "NEWLY_ALLOWED",
        ],
    )
    assert result.exit_code == 1
    assert output.is_file()
    assert '"NEWLY_ALLOWED": 2' in output.read_text()


def test_impact_cli_succeeds_without_fail_gate() -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "impact",
            str(ROOT / "examples/policy.yml"),
            str(ROOT / "examples/policy.yml"),
            str(ROOT / "examples/impact-corpus.yml"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert '"UNCHANGED": 4' in result.output
