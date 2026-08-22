from __future__ import annotations

from permitweave.application.engine import CompiledPolicy, decide
from permitweave.domain.integrity import sha256
from permitweave.domain.sequences import (
    SequenceRecord,
    SequenceReport,
    SequenceStatus,
    SessionSequence,
)


def simulate_sequence(policy: CompiledPolicy, sequence: SessionSequence) -> SequenceReport:
    counts: dict[str, int] = {}
    records: list[SequenceRecord] = []
    first_blocked: int | None = None
    for position, request in enumerate(sequence.requests, start=1):
        effect, reason_code, _, matched = decide(policy, request, session_rule_counts=counts)
        status = (
            SequenceStatus.BLOCKED
            if reason_code == "SESSION_CALL_LIMIT"
            else SequenceStatus.ACCEPTED
        )
        if status is SequenceStatus.BLOCKED and first_blocked is None:
            first_blocked = position
        if status is SequenceStatus.ACCEPTED:
            for rule_id in matched:
                counts[rule_id] = counts.get(rule_id, 0) + 1
        snapshot = dict(sorted(counts.items()))
        records.append(
            SequenceRecord(
                position=position,
                request_id=request.request_id,
                tool=request.tool,
                status=status,
                effect=effect,
                reason_code=reason_code,
                matched_rule_ids=matched,
                session_rule_counts=snapshot,
            )
        )
    report = SequenceReport(
        schema_version=1,
        sequence_name=sequence.name,
        policy_digest=policy.digest,
        total=len(records),
        accepted=sum(record.status is SequenceStatus.ACCEPTED for record in records),
        blocked=sum(record.status is SequenceStatus.BLOCKED for record in records),
        first_blocked_position=first_blocked,
        records=records,
        report_digest="0" * 64,
    )
    return report.model_copy(update={"report_digest": sha256(report.unsigned_payload())})
