from __future__ import annotations

from collections import Counter

from permitweave.application.engine import CompiledPolicy
from permitweave.application.service import evaluate
from permitweave.domain.impact import (
    ImpactClass,
    ImpactCorpus,
    ImpactRecord,
    ImpactReport,
)
from permitweave.domain.integrity import sha256
from permitweave.domain.models import Decision


def analyze_impact(
    baseline: CompiledPolicy,
    candidate: CompiledPolicy,
    corpus: ImpactCorpus,
) -> ImpactReport:
    records: list[ImpactRecord] = []
    for item in corpus.requests:
        before = evaluate(baseline, item.request)
        after = evaluate(candidate, item.request)
        records.append(
            ImpactRecord(
                request_id=item.id,
                impact_class=_classify(before, after),
                baseline_effect=before.effect,
                candidate_effect=after.effect,
                baseline_reason_code=before.reason_code,
                candidate_reason_code=after.reason_code,
                baseline_rule_ids=before.matched_rule_ids,
                candidate_rule_ids=after.matched_rule_ids,
            )
        )
    counts = Counter(record.impact_class for record in records)
    counts_by_class = {impact: counts.get(impact, 0) for impact in ImpactClass}
    report = ImpactReport(
        schema_version=1,
        corpus_name=corpus.name,
        baseline_policy_digest=baseline.digest,
        candidate_policy_digest=candidate.digest,
        total=len(records),
        counts=counts_by_class,
        records=records,
        report_digest="0" * 64,
    )
    return report.model_copy(update={"report_digest": sha256(report.unsigned_payload())})


def forbidden_changes(report: ImpactReport, classes: set[ImpactClass]) -> list[ImpactRecord]:
    return [record for record in report.records if record.impact_class in classes]


def _classify(before: Decision, after: Decision) -> ImpactClass:
    before_effect = before.effect
    after_effect = after.effect
    if before_effect is not after_effect:
        if after_effect.value == "ALLOW":
            return ImpactClass.NEWLY_ALLOWED
        if after_effect.value == "DENY":
            return ImpactClass.NEWLY_DENIED
        return ImpactClass.APPROVAL_CHANGED
    if before.reason_code != after.reason_code:
        return ImpactClass.REASON_CHANGED
    if before.matched_rule_ids != after.matched_rule_ids:
        return ImpactClass.RULE_MATCH_CHANGED
    return ImpactClass.UNCHANGED
