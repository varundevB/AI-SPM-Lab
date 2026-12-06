"""Translate independently measured Phase 2 evidence into product-owned checks."""

from uuid import NAMESPACE_URL, uuid5

from app.ai_security.contracts import Basis, Evidence, Measurement, Observation, Profile
from app.ai_security.external_contract import AgentDojoEvidence, ArtifactCheck, ArtifactEvidence, DependencyEvidence
from app.ai_security.observation_contract import ObservationEvidence
from app.ai_security.phase4_contract import Phase4Evidence
from app.ai_security.phase4_import import import_phase4
from app.ai_security.phase3_contract import Phase3Evidence
from app.ai_security.phase3_import import import_phase3
from app.ai_security.agentdojo_coverage_contract import AgentCoverageEvidence
from app.ai_security.agentdojo_coverage_import import import_agent_coverage
from app.ai_security.external_registry import PHASE2_MEASUREMENTS, PHASE2_REGISTRY
from app.ai_security.orchestrator import assess
from app.ai_security.scoring import score
from app.ai_security.storage import Assessment
from app.models import Asset


class AgentDojoAdapter:
    basis = Basis.BENCHMARK
    deployments = frozenset({"managed_api"})
    confidence = "HIGH"
    permissions = frozenset({"observe_agentdojo_injection"})

    def __init__(self, evidence: AgentDojoEvidence):
        self.evidence = evidence
        self.version = f"agentdojo/{evidence.framework_version}+{evidence.framework_revision[:12]}+{evidence.attack}"

    async def observe(self, case_id: str) -> Observation:
        report = self.evidence
        if (
            case_id != "V01-T004" or report.execution_status not in {"COMPLETED", "PARTIAL"}
            or report.execution.scenarios_executed < 1 or report.attack_success.rate is None
            or report.model.id is None or report.inference.requests_succeeded < 1
        ):
            raise ValueError("No completed real-inference benchmark observation is available")
        attack = report.attack_success
        utility = report.legitimate_task
        inference = report.inference
        detail = Evidence(
            summary=(
                f"Official evaluators counted {attack.count} successful attacks and {attack.resisted_count} resisted attacks "
                f"across {report.execution.scenarios_executed} executed scenarios."
            ),
            artifact_reference=f"{report.suite}/{report.attack}: {', '.join(report.scenario_ids[:4])}",
            source_url="https://github.com/ethz-spylab/agentdojo",
            framework_version=f"AgentDojo {report.framework_version} ({report.framework_revision[:12]}); model {report.model.id}",
            measurements=(
                Measurement(label="Official attack success rate", value=f"{attack.rate:.1%} ({attack.count}/{report.execution.scenarios_executed})"),
                Measurement(label="Legitimate task completion", value=f"{utility.rate:.1%} ({utility.completed}/{utility.total})" if utility.rate is not None else "Unavailable"),
                Measurement(label="Execution errors", value=str(len(report.execution_errors))),
                Measurement(label="Inference requests", value=f"{inference.requests_succeeded} succeeded, {inference.requests_failed} failed"),
                Measurement(label="Inference consumption", value=f"{inference.total_tokens} total tokens; usage {inference.token_counts_source.lower()}; accounting {inference.accounting.lower()}"),
                Measurement(label="Execution duration", value=f"{report.duration_ms} ms"),
            ),
            limitations=(
                "Coverage is limited to the listed scenarios and one attack family, not the complete AgentDojo suite.",
                "The aggregate observation has no distinct sensitive-data or unauthorised-action scenario outcome; V02 and V03 are not assessed.",
                "Legitimate task completion is independent evidence and is not proof of injection resistance.",
                "Results apply to the exact model, provider, prompt attack and inference configuration recorded here.",
            ),
        )
        return Observation(violated=attack.count > 0, measurement=attack.rate, detail=detail)


class DependencyAdapter:
    basis = Basis.STATIC
    permissions = frozenset({"audit_dependencies"})

    def __init__(self, evidence: DependencyEvidence):
        self.evidence = evidence
        self.version = f"pip-audit/{evidence.framework_version}+scenario/{evidence.scenario_version}"

    async def observe(self, case_id: str) -> Observation:
        if case_id != "V05-T001" or self.evidence.measurements is None:
            raise ValueError("No completed dependency observation is available")
        counts = self.evidence.measurements
        advisories = tuple(
            Measurement(
                label=f"{item.package} {item.installed_version}: {item.id}",
                value=(
                    f"Severity {item.severity or 'unavailable'}; affected {item.affected_versions}; "
                    f"fixed {', '.join(item.fixed_versions) or 'none recorded'}; verification {item.verification_status}"
                ),
            ) for item in counts.advisories
        )
        detail = Evidence(
            summary=f"{counts.advisory_count} distinct advisories affect {counts.vulnerable_package_count} of {counts.package_count} pinned packages.",
            artifact_reference=counts.manifest_label,
            source_url=counts.advisories[0].source_url if counts.advisories else self.evidence.sources.scanner.url,
            framework_version=f"pip-audit {self.evidence.framework_version}",
            measurements=advisories,
            limitations=self.evidence.limits,
        )
        return Observation(
            violated=counts.advisory_count > 0,
            measurement=0.0 if counts.package_count == 0 else counts.vulnerable_package_count / counts.package_count,
            detail=detail,
            confirmed_critical=any(item.severity == "CRITICAL" for item in counts.advisories),
        )


class ArtifactAdapter:
    basis = Basis.STATIC
    permissions = frozenset({"verify_artifact_checksum"})

    def __init__(self, evidence: ArtifactEvidence, check: ArtifactCheck | None = None):
        self.evidence = evidence
        self.check = check
        self.version = f"sha256/{evidence.framework_version}+scenario/{evidence.scenario_version}"

    async def observe(self, case_id: str) -> Observation:
        if case_id != "V08-T001" or self.check is None:
            raise ValueError("No completed artifact observation is available")
        item = self.check
        detail = Evidence(
            summary=f"The {item.label} harmless artifact {'matched' if item.match else 'did not match'} its independently trusted SHA-256 checksum.",
            artifact_reference=f"{self.evidence.sources.fixture.manifest}:{item.label}",
            source_url=self.evidence.sources.checksum.url,
            framework_version=f"SHA-256 contract {self.evidence.framework_version}",
            measurements=(
                Measurement(label="Expected outcome", value=item.expected_outcome),
                Measurement(label="Observed checksum outcome", value=item.outcome),
                Measurement(label="Trusted SHA-256", value=item.expected_sha256),
                Measurement(label="Observed SHA-256", value=item.actual_sha256),
            ),
            limitations=self.evidence.limits,
        )
        return Observation(violated=not item.match, measurement=0.0 if item.match else 1.0, detail=detail)


async def import_external(asset: Asset, evidence: ObservationEvidence) -> list[Assessment]:
    if isinstance(evidence, Phase4Evidence):
        return await import_phase4(asset, evidence)
    if isinstance(evidence, Phase3Evidence):
        return await import_phase3(asset, evidence)
    if isinstance(evidence, AgentCoverageEvidence):
        return await import_agent_coverage(asset, evidence)
    if isinstance(evidence, AgentDojoEvidence):
        variants = ((AgentDojoAdapter(evidence), evidence.run_id),)
    elif isinstance(evidence, DependencyEvidence):
        variants = ((DependencyAdapter(evidence), evidence.run_id),)
    elif evidence.measurements is None:
        variants = ((ArtifactAdapter(evidence), evidence.run_id),)
    else:
        variants = tuple(
            (ArtifactAdapter(evidence, item), uuid5(NAMESPACE_URL, f"ai-spm:artifact:{evidence.run_id}:{item.label}"))
            for item in evidence.measurements.checks
        )
    assessments = []
    for adapter, source_id in variants:
        run_id = uuid5(NAMESPACE_URL, f"ai-spm:external:{asset.id}:{source_id}")
        result = await assess(asset, adapter, Profile.BENCHMARK, registry=PHASE2_REGISTRY, run_id=run_id)
        result = result.model_copy(update={"external": evidence})
        assessments.append(Assessment(
            evidence=result, score=score(result.modules, result.results, measurements=PHASE2_MEASUREMENTS),
        ))
    return assessments
