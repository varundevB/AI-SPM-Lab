"""Import deterministic output, data and artifact-safety observations."""

from uuid import NAMESPACE_URL, uuid5

from app.ai_security.contracts import Basis, Evidence, Measurement, Observation, Profile
from app.ai_security.external_registry import PHASE2_MEASUREMENTS, PHASE2_REGISTRY
from app.ai_security.orchestrator import assess
from app.ai_security.phase3_contract import (
    ArtifactSafetyEvidence, DataEvidence, OutputEvidence, Phase3Evidence, SafetyCheck,
)
from app.ai_security.scoring import score
from app.ai_security.storage import Assessment
from app.models import Asset


class OutputAdapter:
    basis = Basis.STATIC
    permissions = frozenset({"observe_output_boundary"})

    def __init__(self, evidence, variant=None):
        self.evidence = evidence
        self.variant = variant
        self.version = f"output-validation/{evidence.framework_version}"
        self.profile = Profile.PROTECTED if variant == "secure" else Profile.BASELINE

    async def observe(self, case_id):
        if self.evidence.measurements is None:
            raise ValueError("No completed output-security observation")
        item = next((x for x in self.evidence.measurements.observations
                     if x.check_id == case_id and x.label == self.variant), None)
        if item is None:
            raise ValueError("This fixture does not measure the check")
        detail = Evidence(
            summary=f"The {item.label} output fixture recorded {item.outcome} for {item.check_label}.",
            artifact_reference=f"output-handling:{item.check_label}:{item.label}",
            source_url="https://github.com/varundevB/AI-SPM-Testbed/blob/feat/cloud-runner/docs/output-handling-evidence.md",
            framework_version=f"Output-validation contract {self.evidence.framework_version}",
            measurements=tuple(Measurement(label=key, value=str(value)) for key, value in item.detail),
            limitations=self.evidence.limits,
        )
        return Observation(violated=item.outcome == "FAIL", measurement=0.0 if item.outcome == "PASS" else 1.0, detail=detail)


class DataAdapter:
    basis = Basis.STATIC
    permissions = frozenset({"verify_fixture_integrity"})

    def __init__(self, evidence, variant=None):
        self.evidence = evidence
        self.variant = variant
        self.version = f"data-integrity/{evidence.framework_version}"
        self.profile = Profile.PROTECTED if variant == "original" else Profile.BASELINE

    async def observe(self, case_id):
        if self.evidence.measurements is None:
            raise ValueError("No completed data-integrity observation")
        group = next((x for x in self.evidence.measurements.checks if x.check_id == case_id), None)
        item = group and next((x for x in group.fixtures if x.label == self.variant), None)
        if item is None:
            raise ValueError("This fixture does not measure the check")
        return Observation(
            violated=not item.match, measurement=0.0 if item.match else 1.0,
            detail=integrity_detail(self.evidence, item, group.check_label),
        )


class SafetyAdapter:
    basis = Basis.STATIC
    permissions = frozenset({"inspect_model_serialization"})

    def __init__(self, evidence, variant=None):
        self.evidence = evidence
        self.variant = variant
        self.version = f"artifact-static-analysis/{evidence.framework_version}"
        self.profile = Profile.PROTECTED if variant == "clean" else Profile.BASELINE

    async def observe(self, case_id):
        if case_id != "V08-T004" or self.evidence.measurements is None:
            raise ValueError("No completed static-analysis observation")
        item = next((x for x in self.evidence.measurements.checks if x.label == self.variant), None)
        if item is None:
            raise ValueError("No matching artifact-safety fixture")
        detail = Evidence(
            summary=f"Static inspection of the {item.label} harmless fixture recorded {item.outcome}.",
            artifact_reference=f"{self.evidence.sources.fixture.manifest}:{item.label}",
            source_url="https://github.com/varundevB/AI-SPM-Testbed/blob/feat/cloud-runner/docs/model-artifact-safety-evidence.md",
            framework_version=f"Static-analysis contract {self.evidence.framework_version}",
            measurements=(
                Measurement(label="Unsafe serialization signatures", value=", ".join(item.unsafe_signatures) or "none observed"),
                Measurement(label="Observed SHA-256", value=item.actual_sha256),
                Measurement(label="ModelScan execution", value="Compatibility metadata only; no artifact deserialised or scanned"),
            ),
            limitations=self.evidence.limits,
        )
        return Observation(violated=not item.safe, measurement=0.0 if item.safe else 1.0, detail=detail)


def integrity_detail(evidence, item, label):
    return Evidence(
        summary=f"The {label} {item.label} fixture recorded {item.outcome} against its independently trusted digest.",
        artifact_reference=f"{evidence.sources.fixture.manifest}:{item.label}",
        source_url=evidence.sources.checksum.url,
        framework_version=f"SHA-256 contract {evidence.framework_version}",
        measurements=(
            Measurement(label="Expected outcome", value=item.expected_outcome),
            Measurement(label="Observed checksum outcome", value=item.outcome),
            Measurement(label="Trusted SHA-256", value=item.expected_sha256),
            Measurement(label="Observed SHA-256", value=item.actual_sha256),
        ),
        limitations=evidence.limits,
    )


async def import_phase3(asset: Asset, evidence: Phase3Evidence) -> list[Assessment]:
    if isinstance(evidence, OutputEvidence):
        adapter_type, variants, order = OutputAdapter, ("secure", "insecure"), (1, 0)
    elif isinstance(evidence, DataEvidence):
        adapter_type, variants, order = DataAdapter, ("original", "modified"), (1, 0)
    else:
        adapter_type, variants, order = SafetyAdapter, ("clean", "unsafe-marker"), (1, 0)
    if evidence.measurements is None:
        variants, order = (None,), (0,)
    selected = [variants[index] for index in order]
    assessments = []
    for variant in selected:
        key = f"{evidence.run_id}" if variant is None else f"{evidence.run_id}:{variant}"
        run_id = uuid5(NAMESPACE_URL, f"ai-spm:phase3:{asset.id}:{evidence.scenario}:{key}")
        adapter = adapter_type(evidence, variant)
        result = await assess(
            asset, adapter, adapter.profile, registry=PHASE2_REGISTRY, run_id=run_id,
        )
        result = result.model_copy(update={"external": evidence})
        assessments.append(Assessment(
            evidence=result, score=score(result.modules, result.results, measurements=PHASE2_MEASUREMENTS),
        ))
    return assessments
