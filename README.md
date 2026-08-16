# PermitWeave

**A local-first, explainable runtime policy gateway for AI tool calls.**

PermitWeave gives an agent tool call a deterministic checkpoint before it reaches an executor. It evaluates a versioned policy, returns `ALLOW`, `DENY`, or `REQUIRE_APPROVAL`, explains the matched rules, and writes a redacted hash-linked receipt. It is deliberately small, offline-friendly, and independent of any model provider.

> PermitWeave is a policy decision point, not a sandbox, secret manager, or guarantee against malicious code. Run it in front of the component that executes tools.

## Why it exists

Static capability scanners answer what an agent *could* reach, while observability systems explain what an agent *already did*. PermitWeave covers the runtime decision boundary: should this particular actor call this particular tool with these capabilities and side effects right now?

## Features

| Capability | Result |
|---|---|
| Deterministic policy evaluation | Same request and policy produce the same decision contract. |
| Explainable outcomes | Stable reason codes, matched rule IDs, and human-readable explanations. |
| Safe defaults | Default deny, strict schemas, bounded policy files, and no command execution. |
| Approval gates | Risky side effects can require an explicit approval group. |
| Redacted receipts | Sensitive-looking arguments are redacted before persistence. |
| Tamper evidence | Canonical JSON and a hash chain detect receipt modification. |
| CLI and HTTP | The same application service powers automation and local gateway use. |

## Quick start

PermitWeave supports Python 3.11+.

```bash
git clone https://github.com/Alqudimi/PermitWeave.git
cd PermitWeave
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
permitweave validate examples/policy.yml
permitweave decide examples/policy.yml examples/read-request.json
permitweave verify-receipts .permitweave/receipts.jsonl
```

The example request is allowed and the `token` argument appears only as `[REDACTED]` in the receipt.

## Run the gateway

```bash
permitweave serve examples/policy.yml
curl -s http://127.0.0.1:8787/health
curl -s -X POST http://127.0.0.1:8787/v1/decisions \
  -H 'content-type: application/json' \
  -d @examples/read-request.json
```

The HTTP surface is intentionally small: `GET /health`, `POST /v1/policies/validate`, `POST /v1/decisions`, and `GET /v1/receipts/verify`. Invalid payloads use FastAPI's structured validation response; domain errors fail closed with a stable code.

## Policy example

```yaml
schema_version: 1
default_effect: DENY
rules:
  - id: allow-read-repository
    effect: ALLOW
    tools: [read_repository]
    required_capabilities: [repo:read]
    side_effects: [PURE]
    reason: Read-only repository access is allowed.
  - id: approve-publish
    effect: REQUIRE_APPROVAL
    tools: [publish_release]
    side_effects: [EXTERNAL_WRITE]
    approval_group: release-managers
    reason: Publishing requires human approval.
```

Rules are evaluated in declaration order. Empty selectors mean “any value” for that selector. A request that matches no rule receives the policy's `default_effect`, which is `DENY` in the recommended secure baseline.

## Architecture

```text
CLI / HTTP adapter
        |
        v
Boundary validation -> ToolCallRequest -> CompiledPolicy -> DecisionEngine
                                                        |
                                                        +--> Decision
                                                        |
                                                        v
                                          Redaction -> Hash-linked receipt
```

The domain models and decision engine do not depend on FastAPI, Click, filesystem paths, subprocesses, sockets, or model APIs. Adapters are responsible for parsing and transport; the application layer coordinates use cases; the receipt sink is append-only and verifiable.

## Security boundary

PermitWeave never executes a requested tool, follows a URL, imports user modules, evaluates expressions, or forwards credentials. Policy and request inputs are bounded and validated at the edge. Receipts contain redacted request data, not the original payload. The default server binding is localhost. These controls reduce risk but do not replace process isolation, authorization at the executor, network egress controls, or a sandbox for untrusted code.

## Development and verification

```bash
make install
make test
make lint
make typecheck
make audit
make build
```

Tests cover policy precedence, default deny, approval gates, destructive side effects, malformed input, redaction, receipt integrity, API behavior, and regression paths. Performance claims are intentionally omitted until benchmark data is published.

## Roadmap

The next compatible slices are ToolAtlas manifest import, an MCP adapter, SQLite indexing, signed policy bundles, OpenTelemetry spans, and a distributed gateway mode. Each feature must preserve the domain contract and keep the core free of execution privileges.

## Contributing and security

Contributions should include a focused test and preserve deterministic output. Read [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before opening an issue or pull request. Please report vulnerabilities privately according to the security policy.

## License

MIT © 2026 Abdulaziz Alqudimi
