"""Compare immutable observations without evaluating current configuration."""

from app.scans import Scan


def compare_scans(baseline: Scan, target: Scan) -> dict:
    if baseline.asset_id != target.asset_id:
        raise ValueError("Observations must belong to the same asset")
    before = {check.rule_id: check for check in baseline.evaluation.checks}
    after = {check.rule_id: check for check in target.evaluation.checks}
    if baseline.evaluation.policy_version != target.evaluation.policy_version or before.keys() != after.keys():
        raise ValueError("Observations must use the same policy and rule set")
    changes = []
    for rule_id, check in after.items():
        prior = before[rule_id]
        changes.append({
            "rule_id": rule_id, "before": prior.model_dump(mode="json"), "after": check.model_dump(mode="json"),
            "status_changed": prior.status != check.status,
            "evidence_changed": prior.evidence != check.evidence,
        })
    old = baseline.asset_snapshot.model_dump(mode="json", exclude={"id", "created_at"})
    new = target.asset_snapshot.model_dump(mode="json", exclude={"id", "created_at"})
    return {
        "basis": "saved_declarations", "asset_id": str(target.asset_id),
        "baseline": baseline.as_summary().model_dump(mode="json"),
        "target": target.as_summary().model_dump(mode="json"),
        "summary_delta": {key: value - baseline.evaluation.summary.model_dump()[key] for key, value in target.evaluation.summary.model_dump().items()},
        "changed_rule_count": sum(item["status_changed"] or item["evidence_changed"] for item in changes),
        "rules": changes,
        "metadata_changes": {key: {"before": old[key], "after": value} for key, value in new.items() if old[key] != value},
        "limitations": "Differences describe two saved declarations, not verified remediation or live security changes.",
    }
