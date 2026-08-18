# Architecture

PermitWeave is organized around a small domain core and explicit adapters.

| Layer | Responsibility | Must not do |
|---|---|---|
| Domain | Typed requests, policies, decisions, receipts, canonical integrity | Import web frameworks or perform I/O |
| Application | Compile policies, evaluate requests, redact and persist receipts | Execute tools or make network calls |
| Adapters | Parse YAML/JSON, persist JSONL, translate HTTP payloads | Hide policy semantics or bypass validation |
| Interfaces | CLI and FastAPI transport | Reimplement business rules |

The runtime sequence is boundary validation, policy loading and compilation, deterministic matching, decision creation, redaction, receipt append, and response rendering. The CLI and HTTP API invoke the same application service, which prevents transport-specific behavior drift.

## Rule semantics

Rules are evaluated in declaration order, and the first matching rule is selected. An empty actor, tool, capability, or side-effect selector matches any value for that selector. A rule requiring approval must specify an approval group. If no rule matches, the document default is returned. The recommended secure default is `DENY`.

## Integrity semantics

A receipt stores the previous receipt digest, redacted request, decision projection, and policy digest. The receipt digest is SHA-256 over canonical JSON with sorted keys and compact separators. Verification recomputes every digest and checks the chain link. The JSONL file is append-only by application convention; operating-system permissions and storage controls remain the deployer's responsibility.

## Extension points

Future adapters can translate MCP `tools/call`, OpenAI-style tool calls, or internal RPC messages into `ToolCallRequest` without changing the policy engine. A future storage port can index receipts in SQLite while retaining the JSONL canonical record. A future policy signer can validate policy provenance before compilation. These extensions are intentionally not part of the 0.1.0 security claim.

## Signed bundle boundary

In v0.3, signed policy bundles add a provenance boundary before `CompiledPolicy`. The bundle loader validates bounded JSON, the verifier checks the explicit public-key trust root, timestamps, canonical policy digest, and Ed25519 signature, and only then does the application compile the embedded `PolicyDocument`. A failed verification has no unsigned fallback in `decide-bundle`.

```text
Signed JSON bundle -> schema validation -> timestamp/digest/signature verification
                                                       |
                                                       v
                                             PolicyDocument -> CompiledPolicy
                                                       |
                                                       v
                                             Decision -> redacted receipt
```

The signing layer is deliberately offline-first. It does not fetch keys or issuer metadata, and it does not persist private keys. Key rotation is represented by a new `key_id` and an operator-managed public-key trust set.
