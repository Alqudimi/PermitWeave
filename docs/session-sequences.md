# Session Policy Sequences

PermitWeave v0.6 adds **session policy sequences**: deterministic simulation of an ordered trace of tool-call requests while carrying bounded session state between decisions. This is useful when a policy depends not only on the current request, but also on what the same session has already done.

> A sequence report is a replayable decision artifact. It does not execute tools, persist a session, or prove that an external executor enforced the result.

## Use cases

Session sequences cover controls such as one-time reads, bounded calls, staged workflows, and review of an agent trace before execution. They complement single-request decisions and policy impact analysis:

| Capability | Question answered |
|---|---|
| Single decision | Is this request permitted now? |
| Impact analysis | How does a candidate policy change behavior over a request corpus? |
| Session sequence | How does behavior evolve as ordered requests consume session limits? |

## Policy model

A rule may set `max_calls_per_session` to a non-negative integer. The limit is scoped to the matching rule and session simulation. A request that matches a limited rule is accepted until the count reaches the limit; subsequent matching requests receive the stable reason code `SESSION_CALL_LIMIT` and status `BLOCKED` in the sequence report.

```yaml
rules:
  - id: allow-read-once
    effect: ALLOW
    tools: [read_repository]
    required_capabilities: [repo:read]
    side_effects: [PURE]
    max_calls_per_session: 1
    reason: A session may read the repository once.
```

The ordinary decision engine remains backward compatible. Without session counts, a normal `ALLOW`, `DENY`, or `REQUIRE_APPROVAL` decision is returned. In a sequence, only an accepted call increments the relevant rule counter; a call blocked by its session limit does not consume another slot. Rules are evaluated in declaration order, so rule precedence remains deterministic.

## Sequence input and output

A sequence file has a schema version, a name, and an ordered `requests` list. Each request uses the same strict request contract as the regular decision commands.

```yaml
schema_version: 1
name: repeated-read-session
requests:
  - request_id: session-read-001
    actor: developer
    tool: read_repository
    arguments: {}
    capabilities: [repo:read]
    side_effect: PURE
```

Run the simulator with:

```bash
permitweave sequence \
  examples/session-policy.yml \
  examples/session-sequence.yml
```

The JSON report includes the sequence name, total/accepted/blocked counts, the first blocked position, per-request decisions, rule counters after each step, and a canonical report digest. The digest is calculated over the unsigned report payload and makes the report suitable for deterministic CI artifacts.

Use `--output` to save the report and `--fail-on-block` to make any blocked step fail the command:

```bash
permitweave sequence examples/session-policy.yml examples/session-sequence.yml \
  --output .permitweave/session-sequence.json \
  --fail-on-block
```

The example intentionally produces a blocked second `read_repository` call. This is expected behavior and demonstrates how the command can act as a CI gate.

## Determinism and boundaries

The simulator starts with an empty in-memory counter map for every invocation. It does not read a database, use wall-clock time, call a model, access a network, or invoke a tool. The same policy and sequence therefore produce the same report. The sequence name and request IDs are input data, not hidden state.

Session state is deliberately limited to counters derived from the current trace. PermitWeave v0.6 does not claim distributed session coordination, crash recovery, replay protection, concurrency control, or executor enforcement. A production deployment must bind the report or decision result to the component that actually invokes tools and must define how session identity, authorization, and concurrent calls are handled.

## Testing and review

The repository tests cover repeated matching calls, deterministic report generation, first-blocked position, report digest binding, CLI output, and the optional failure gate:

```bash
pytest tests/test_sequences.py
```

For change review, run sequence simulation after policy contract tests and impact analysis. A blocked sequence should be reviewed as an intentional control outcome, not silently ignored by a pipeline.
