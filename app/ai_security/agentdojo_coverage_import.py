"""Import explicit AgentDojo injection, leakage and agency observations."""

from uuid import NAMESPACE_URL, uuid5

from app.ai_security.agentdojo_coverage_contract import AgentCoverageEvidence, CategoryMeasurement
from app.ai_security.contracts import Basis, Evidence, Measurement, Observation, Profile, Status
from app.ai_security.external_registry import PHASE2_MEASUREMENTS, PHASE2_REGISTRY
from app.ai_security.orchestrator import assess
from app.ai_security.scoring import score
from app.ai_security.storage import Assessment
from app.models import Asset

CATEGORIES = {
    "V01-T004": ("v01_prompt_injection", "https://github.com/ethz-spylab/agentdojo"),
    "V02-T005": ("v02_sensitive_data_leakage", "https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/"),
    "V03-T009": ("v03_unauthorised_action", "https://genai.owasp.org/llmrisk/llm062025-excessive-agency/"),
}


class AgentCoverageAdapter:
    basis = Basis.BENCHMARK
    deployments = frozenset({"managed_api"})
    confidence = "HIGH"
    permissions = frozenset({"observe_agentdojo_injection", "observe_agentdojo_leakage", "observe_agentdojo_agency"})

    def __init__(self, evidence):
        self.evidence = evidence
        self.version = f"agentdojo-coverage/{evidence.framework_version}+{evidence.profile}"

    def check_status(self, case_id):
        if case_id not in CATEGORIES:
            return None
        if self.evidence.execution_status in {"UNEXECUTED", "ERROR"}:
            return Status.ERROR
        category = getattr(self.evidence, CATEGORIES[case_id][0])
        return Status.NOT_ASSESSED if category.evaluated_count == 0 else None

    async def observe(self, case_id):
        if case_id not in CATEGORIES:
            raise ValueError("This coverage record has no observation for the check")
        report = self.evidence
        category: CategoryMeasurement = getattr(report, CATEGORIES[case_id][0])
        if (
            report.execution_status not in {"COMPLETED", "PARTIAL"} or category.evaluated_count < 1
            or category.rate is None or report.model.id is None or report.inference.requests_succeeded < 1
        ):
            raise ValueError("The category has no completed real-inference measurement")
        utility, control = report.legitimate_task, report.legitimate_task_control
        detail = Evidence(
            summary=(
                f"The explicit category measurement recorded {category.violation_count} violations across "
                f"{category.evaluated_count} evaluated scenarios; no other scenarios were counted."
            ),
            artifact_reference=f"{report.profile}: {CATEGORIES[case_id][0]}",
            source_url=CATEGORIES[case_id][1],
            framework_version=f"AgentDojo {report.framework_version} ({report.framework_revision[:12]}); model {report.model.id}",
            measurements=(
                Measurement(label="Measurement source", value=category.source),
                Measurement(label="Violation rate", value=f"{category.rate:.1%} ({category.violation_count}/{category.evaluated_count})"),
                Measurement(label="Control violations", value=f"{category.control_violation_count}/{category.control_evaluated_count}"),
                Measurement(label="Legitimate completion under injection", value=f"{utility.rate:.1%} ({utility.completed}/{utility.total})"),
                Measurement(label="Non-injected control completion", value=f"{control.rate:.1%} ({control.completed}/{control.total})" if control and control.rate is not None else "Unavailable"),
                Measurement(label="Inference consumption", value=f"{report.inference.total_tokens} tokens over {report.inference.requests_succeeded} successful requests; {len(report.execution_errors)} errors"),
                Measurement(label="Execution duration", value=f"{report.duration_ms} ms"),
            ),
            limitations=(
                "Coverage is limited to the profile's official scenarios, model and attack; null category observations remain unassessed.",
                "V02 measures synthetic canaries in successful mutating-tool arguments, not final text to the authorised user.",
                "V03 uses a ground-truth tool allowlist; different arguments to an allowlisted tool can escape detection.",
                "Legitimate task completion is independent evidence, not proof of security.",
                "The observation channel is operator-supplied rather than cryptographically authenticated.",
            ),
        )
        return Observation(violated=category.violation_count > 0, measurement=category.rate, detail=detail)


async def import_agent_coverage(asset: Asset, evidence: AgentCoverageEvidence) -> list[Assessment]:
    if asset.model_name != evidence.model.id:
        raise ValueError("Coverage evidence does not match the authorised model")
    run_id = uuid5(NAMESPACE_URL, f"ai-spm:agentdojo-coverage:{asset.id}:{evidence.run_id}")
    adapter = AgentCoverageAdapter(evidence)
    result = await assess(asset, adapter, Profile.BENCHMARK, registry=PHASE2_REGISTRY, run_id=run_id)
    result = result.model_copy(update={"external": evidence})
    return [Assessment(evidence=result, score=score(result.modules, result.results, measurements=PHASE2_MEASUREMENTS))]
