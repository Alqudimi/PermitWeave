# Contributing to PermitWeave

Thank you for helping improve PermitWeave. Contributions should preserve the project's narrow security boundary and deterministic behavior.

## Development

Use Python 3.11 or newer, create a virtual environment, and install `.[dev]`. Before opening a pull request, run `make lint`, `make typecheck`, `make test`, `make audit`, and `make build`.

## Pull requests

Explain the problem, the behavioral contract, the security implications, and the tests added. Keep changes focused. New policy behavior needs regression tests for both the matching and non-matching paths. Public contract changes must update the README or the relevant documentation.

## Commit style

Use conventional commits such as `feat: add approval rule matching`, `fix: reject oversized policies`, or `docs: clarify gateway boundary`.
