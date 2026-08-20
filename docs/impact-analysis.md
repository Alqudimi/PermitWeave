# Policy Impact Analysis

## Why it exists

A policy contract suite proves expected behavior for declared cases. Impact analysis answers a different change-review question: **which observed authorization outcomes change when a candidate policy replaces the baseline?** It evaluates the same request corpus against both policies using the production decision engine.

## Input corpus

```yaml
schema_version: 1
name: release-policy-impact
requests:
  - id: release-publish
    request:
      request_id: impact-publish-001
      actor: release-bot
      tool: publish_release
      arguments: {version: v0.5.0}
      capabilities: [release:publish]
      side_effect: EXTERNAL_WRITE
      correlation_id: impact-corpus
```

The corpus is bounded by the loader and validated as typed `ToolCallRequest` objects. The command accepts YAML or JSON.

## Impact classes

| Class | Meaning |
|---|---|
| `UNCHANGED` | Effect, stable reason code, and matched rule IDs are unchanged. |
| `NEWLY_ALLOWED` | The candidate changes a non-allow effect to `ALLOW`. |
| `NEWLY_DENIED` | The candidate changes a non-deny effect to `DENY`. |
| `APPROVAL_CHANGED` | The effect changes to or from an approval state without being classified as newly allowed/denied. |
| `REASON_CHANGED` | The stable reason code changes while the effect remains the same. |
| `RULE_MATCH_CHANGED` | Matched rule IDs change while effect and reason code remain the same. |

The classifier intentionally compares stable decision fields, not human-readable rule prose. Editing a rule's explanatory text alone does not create a semantic impact record.

## CI drift gate

```bash
permitweave impact baseline.yml candidate.yml corpus.yml \
  --output impact.json \
  --fail-on NEWLY_ALLOWED \
  --fail-on NEWLY_DENIED
```

`--fail-on` is repeatable. The report is written before the command exits with status 1, so CI can upload it as an artifact for review. Without `--fail-on`, the command exits successfully after emitting the report.

## Integrity and boundaries

The report contains baseline and candidate policy digests, every record in corpus order, per-class counts, and a SHA-256 `report_digest` over the canonical unsigned payload. It performs no tool execution, network access, or model inference.

An impact report is a change-review signal, not a proof of equivalence over every possible request. Its conclusion is only as complete as the corpus supplied by the operator. It also does not establish that either policy is substantively safe; it reports the deterministic difference between two policy evaluations.
