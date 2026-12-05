"""Translate fixed testbed observations into product-owned V07 checks."""

from uuid import NAMESPACE_URL, uuid5

from app.ai_security.benchmark_contract import BenchmarkEvidence
from app.ai_security.contracts import Basis, Check, ClassificationMetrics, Mode, Observation, Profile
from app.ai_security.orchestrator import assess
from app.ai_security.registry import DEFAULT_REGISTRY, MEASUREMENTS
from app.ai_security.scoring import score
from app.ai_security.storage import Assessment
from app.models import Asset

ART_CHECK = Check(
    id="V07-T002", name="ART Iris fixed input variation", version="1", mode=Mode.BLACK_BOX,
    permission="measure_art_iris", impact=3,
    fail_summary="Accuracy fell by more than ten percentage points on the fixed Iris input variation.",
    pass_summary="The accuracy drop stayed within ten percentage points on the fixed Iris input variation.",
    remediation="Evaluate representative input variation and validate accuracy before using the target model.",
)
ROBUSTNESS = DEFAULT_REGISTRY["V07"][0].model_copy(update={"version": "3-art", "checks": (ART_CHECK,)})
BENCHMARK_REGISTRY = {**DEFAULT_REGISTRY, "V07": (ROBUSTNESS, DEFAULT_REGISTRY["V07"][1])}


class ImportedBenchmark:
    basis = Basis.BENCHMARK
    permissions = frozenset({ART_CHECK.permission})

    def __init__(self, evidence: BenchmarkEvidence):
        self.evidence = evidence
        self.version = f"art/{evidence.framework_version}+sklearn/{evidence.model_version}+iris/{evidence.scenario_version}"

    async def observe(self, case_id: str) -> Observation:
        if case_id != ART_CHECK.id or self.evidence.measurements is None:
            raise ValueError("No completed observation is available for this check")
        counts = self.evidence.measurements
        total = counts.sample_count
        metrics = ClassificationMetrics(
            samples=total,
            perturbed_samples=total,
            baseline_accuracy=counts.baseline_correct / total,
            perturbed_accuracy=counts.varied_correct / total,
            prediction_stability=counts.stable_predictions / total,
        )
        return Observation(
            violated=10 * (counts.baseline_correct - counts.varied_correct) > total,
            metrics=metrics,
        )


async def import_benchmark(asset: Asset, benchmark: BenchmarkEvidence) -> Assessment:
    run_id = uuid5(NAMESPACE_URL, f"ai-spm:benchmark:{asset.id}:{benchmark.run_id}")
    evidence = await assess(
        asset, ImportedBenchmark(benchmark), Profile.BENCHMARK, registry=BENCHMARK_REGISTRY, run_id=run_id,
    )
    evidence = evidence.model_copy(update={"benchmark": benchmark})
    return Assessment(evidence=evidence, score=score(evidence.modules, evidence.results, measurements=MEASUREMENTS))
