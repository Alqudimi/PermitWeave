# Policy Contract Testing

## Purpose

Policy Contract Testing turns authorization intent into executable regression coverage. A suite describes representative actors, tools, capabilities, side-effect classes, and expected decisions. PermitWeave runs those cases through the same compiled policy and decision engine used by the gateway.

## Suite schema

```yaml
schema_version: 1
name: baseline-policy-contracts
cases:
  - id: read-is-allowed
    actor: developer-agent
    tool: read_repository
    capabilities: [repo:read]
    side_effect: PURE
    expected_effect: ALLOW
    expected_reason_code: RULE_ALLOW
    expected_rule_ids: [allow-read-repository]
```

`expected_reason_code` and `expected_rule_ids` are optional when a suite wants to assert only the decision effect. They are useful when a security review depends on a particular rule rather than an accidental default. Case IDs must be unique in practice, and all unknown fields are rejected by the typed schema.

## CLI behavior

`permitweave test-policy POLICY SUITE` returns JSON by default. It exits `0` only when every case passes and exits `1` when a contract fails. With `--format junit`, the command emits a JUnit-compatible testsuite document; `--output` writes it to a file for CI artifact collection.

A failure reports the expected and actual effect, reason code, and matched rule IDs. The runner does not execute tools, write receipts, call an LLM, or make network requests. This makes it safe to run in pull requests and local pre-commit workflows.

## Design principles

The contract runner is intentionally downstream of policy compilation and upstream of transport. It therefore tests behavior at the domain/application boundary rather than duplicating the policy matcher in a second test implementation. This reduces the risk of tests passing while the production path behaves differently.

Contract cases should include at least one default-deny case, every approval gate, each destructive side-effect rule, and representative least-privilege cases. They should not encode secrets or real customer data.
