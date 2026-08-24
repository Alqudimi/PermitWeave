## Summary

Describe the problem and the user-visible change.

## Design notes

Explain the affected domain contract, adapter boundary, and compatibility impact.

## Verification

- [ ] `ruff check .`
- [ ] `ruff format --check .`
- [ ] `mypy src`
- [ ] `pytest --cov=permitweave --cov-report=term-missing`
- [ ] Relevant CLI/API or Docker smoke test completed
- [ ] Documentation and changelog updated

## Security review

State whether the change handles secrets, executes tools, performs network I/O, changes trust boundaries, or alters redaction/integrity behavior. If none apply, say so explicitly.

## Checklist

- [ ] No secrets or private data are included.
- [ ] Tests cover happy paths, failure paths, and compatibility where relevant.
- [ ] The change preserves deterministic behavior unless the contract explicitly changes.
