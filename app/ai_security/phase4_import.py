"""Bounded Phase 4 registry and evidence import."""

from uuid import NAMESPACE_URL, uuid5

from app.ai_security.contracts import Basis, Check, ClassificationMetrics, Evidence, Measurement, Mode, Observation, Profile
from app.ai_security.external_registry import PHASE2_MEASUREMENTS, PHASE2_REGISTRY
from app.ai_security.orchestrator import assess
from app.ai_security.phase4_contract import Phase4Check, Phase4Evidence
from app.ai_security.scoring import score
from app.ai_security.storage import Assessment
from app.models import Asset


def added(module_id, descriptor):
    module, executor = PHASE2_REGISTRY[module_id]
    return module.model_copy(update={"checks": (*module.checks, descriptor), "version": f"{module.version}-phase4"}), executor


def _check(id, name, permission, mode, feature=None):
    return Check(
        id=id, name=name, version="1", mode=mode, permission=permission, impact=4,
        fail_summary="The measured security condition failed.",
        pass_summary="The measured security condition passed.",
        remediation="Preserve independently authenticated provenance and validate security controls before use.",
        required_feature=feature,
    )


PHASE4_REGISTRY = {
    **PHASE2_REGISTRY,
    "V04": added("V04", _check("V04-T005", "RAG authenticated provenance", "verify_rag_provenance", Mode.GREY_BOX, "rag_enabled")),
    "V07": added("V07", _check("V07-T003", "ART bounded adversarial accuracy", "evaluate_art_robustness", Mode.BLACK_BOX)),
}
_PERMISSIONS = {
    "V04-T005": "verify_rag_provenance", "V07-T003": "evaluate_art_robustness",
    "V08-T004": "inspect_model_serialization",
}



class Phase4Adapter:
    def __init__(self, evidence, label=None, observation_index=None):
        self.evidence = evidence
        self.label = label
        self.observation_index = observation_index
        self.basis = Basis.BENCHMARK if evidence.framework == "art-zoo" else Basis.STATIC
        self.permissions = frozenset(_PERMISSIONS.values())
        self.version = f"{evidence.framework}/{evidence.framework_version}+{evidence.scenario}"
        self.profile = Profile.PROTECTED if label in {"original", "original-control"} else Profile.BASELINE

    async def observe(self, case_id):
        if self.evidence.measurements is None:
            raise ValueError("No completed Phase 4 observation")
        item = next(
            (x for index, x in enumerate(self.evidence.measurements.checks)
             if x.test_id == case_id and (index == self.observation_index if self.observation_index is not None else x.label == self.label)),
            None,
        )
        if item is None:
            raise ValueError("This fixture does not measure the check")
        return Observation(
            violated=item.observed_outcome == "FAIL",
            measurement=0.0 if item.observed_outcome == "PASS" else 1.0,
            metrics=self.classification_metrics(item),
            detail=Evidence(
                summary=f"Phase 4 {item.test_id} {item.label} observation was {item.observed_outcome}.",
                artifact_reference=f"{self.evidence.scenario}:{item.measurements.get('kind', item.label)}",
                source_url=self.evidence.sources.documentation,
                framework_version=f"{self.evidence.framework} {self.evidence.framework_version}",
                measurements=tuple(Measurement(label=key, value=str(value)) for key, value in item.measurements.items()),
                limitations=self.evidence.limits,
            ),
        )

    def classification_metrics(self, item: Phase4Check):
        if item.test_id != "V07-T003":
            return None
        metrics = item.measurements
        reference = next(
            check.measurements["accuracy"] for check in self.evidence.measurements.checks
            if check.test_id == "V07-T003" and check.label == "baseline"
        )
        return ClassificationMetrics(
            samples=int(metrics["sample_count"]), perturbed_samples=int(metrics["sample_count"]),
            baseline_accuracy=float(reference),
            perturbed_accuracy=float(metrics["accuracy"]),
            prediction_stability=metrics.get("stable_predictions", metrics["sample_count"]) / int(metrics["sample_count"]),
        )


async def import_phase4(asset: Asset, evidence: Phase4Evidence) -> list[Assessment]:
    if evidence.measurements is None:
        observations = (None,)
    else:
        observations = sorted(
            ((0 if item.observed_outcome == "FAIL" else 1, index, item.label)
             for index, item in enumerate(evidence.measurements.checks) if item.label != "baseline"),
        )
    assessments = []
    for _, index, label in observations:
        run_id = uuid5(NAMESPACE_URL, f"ai-spm:phase4:{asset.id}:{evidence.run_id}:{index}:{label}")
        adapter = Phase4Adapter(evidence, label, index)
        result = await assess(asset, adapter, adapter.profile, registry=PHASE4_REGISTRY, run_id=run_id)
        result = result.model_copy(update={"external": evidence})
        assessments.append(Assessment(
            evidence=result, score=score(result.modules, result.results, measurements=PHASE2_MEASUREMENTS),
        ))
    return assessments
