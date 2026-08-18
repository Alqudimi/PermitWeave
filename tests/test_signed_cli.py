from pathlib import Path

from click.testing import CliRunner

from permitweave.interfaces.cli import main

ROOT = Path(__file__).parents[1]


def test_signed_bundle_cli_lifecycle(tmp_path: Path) -> None:
    runner = CliRunner()
    private_key = tmp_path / "private.pem"
    public_key = tmp_path / "public.pem"
    bundle = tmp_path / "policy.bundle.json"
    receipts = tmp_path / "receipts.jsonl"

    generated = runner.invoke(
        main,
        ["keygen", "--private-key", str(private_key), "--public-key", str(public_key)],
    )
    assert generated.exit_code == 0
    signed = runner.invoke(
        main,
        [
            "sign-policy",
            str(ROOT / "examples/policy.yml"),
            str(bundle),
            "--private-key",
            str(private_key),
            "--key-id",
            "test-key",
            "--issuer",
            "test-suite",
            "--expires-at",
            "2030-01-01T00:00:00Z",
        ],
    )
    assert signed.exit_code == 0
    verified = runner.invoke(main, ["verify-bundle", str(bundle), "--public-key", str(public_key)])
    assert verified.exit_code == 0
    decided = runner.invoke(
        main,
        [
            "decide-bundle",
            str(bundle),
            str(ROOT / "examples/read-request.json"),
            "--public-key",
            str(public_key),
            "--receipts",
            str(receipts),
        ],
    )
    assert decided.exit_code == 0
    assert '"effect": "ALLOW"' in decided.output
    assert receipts.is_file()
