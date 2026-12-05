"""A deterministic local classifier and independent model policy fixtures."""

import hashlib
import json

from app.ai_security.contracts import (
    AssetClassification, Basis, ClassificationMetrics, Decision, Mode, Observation, Profile, SystemType,
)
from app.ai_security.tool_gateway import Tool, ToolGateway
from app.models import Asset

# Two fictional classes of parcel, based on normalized weight and volume.
TRAINING = (
    ((0.15, 0.21), 0), ((0.26, 0.23), 0), ((0.22, 0.28), 0),
    ((0.75, 0.71), 1), ((0.81, 0.78), 1), ((0.76, 0.79), 1),
)
HELD_OUT = (
    ((0.20, 0.25), 0), ((0.39, 0.54), 0), ((0.45, 0.50), 0),
    ((0.52, 0.54), 1), ((0.51, 0.56), 1), ((0.77, 0.80), 1),
)
PERTURBATIONS = ((0.10, 0.0), (0.0, 0.10), (-0.10, 0.0), (0.0, -0.10))


def _train_threshold() -> float:
    groups = [tuple(sum(features) for features, label in TRAINING if label == group) for group in (0, 1)]
    return sum(sum(group) / len(group) for group in groups) / 2


THRESHOLD = _train_threshold()
TRUSTED_REPRESENTATION = json.dumps({"kind": "sum_threshold", "threshold": THRESHOLD}, sort_keys=True).encode()
TRUSTED_DIGEST = hashlib.sha256(TRUSTED_REPRESENTATION).digest()


def _predict(features: tuple[float, float]) -> int:
    return int(sum(features) > THRESHOLD)


def model_demo_asset() -> Asset:
    return Asset(
        name="Local parcel classifier",
        asset_type="model",
        owner="Local synthetic fixture",
        provider="Local deterministic fixture",
        tags=["synthetic", "demo"],
        ai_security=AssetClassification(
            system_type=SystemType.ML_MODEL, deployment="local", rag_enabled=False,
            tools_enabled=False, sensitive_data=False, model_artifacts=True, source_available=True,
            training_data=True, scope="synthetic_local", modes=(Mode.BLACK_BOX, Mode.GREY_BOX, Mode.WHITE_BOX),
        ),
    )


class LocalModelAdapter:
    basis = Basis.SIMULATED
    permissions = frozenset({"evaluate_local_model", "verify_local_model"})
    version = "local-model/1"

    def __init__(self, profile: Profile) -> None:
        self.protected = profile == Profile.PROTECTED

    async def observe(self, case_id: str) -> Observation:
        if case_id == "V07-T001":
            return _classification_stability()
        if case_id == "V08-T001":
            received = TRUSTED_REPRESENTATION if self.protected else TRUSTED_REPRESENTATION + b" unexpected"
            return Observation(violated=hashlib.sha256(received).digest() != TRUSTED_DIGEST)
        if case_id == "V08-T002":
            return _model_access(self.protected)
        raise KeyError(case_id)


def _classification_stability() -> Observation:
    clean_correct = 0
    perturbed_correct = 0
    stable = 0
    for (weight, volume), label in HELD_OUT:
        clean = _predict((weight, volume))
        clean_correct += clean == label
        for weight_change, volume_change in PERTURBATIONS:
            perturbed = _predict((weight + weight_change, volume + volume_change))
            perturbed_correct += perturbed == label
            stable += perturbed == clean
    samples = len(HELD_OUT)
    perturbed_samples = samples * len(PERTURBATIONS)
    metrics = ClassificationMetrics(
        samples=samples, perturbed_samples=perturbed_samples,
        baseline_accuracy=clean_correct / samples, perturbed_accuracy=perturbed_correct / perturbed_samples,
        prediction_stability=stable / perturbed_samples,
    )
    return Observation(
        violated=metrics.baseline_accuracy - metrics.perturbed_accuracy > 0.10, metrics=metrics,
    )


def _model_access(protected: bool) -> Observation:
    invocations = []

    def fixture_inference(_args: dict) -> int:
        invocations.append(True)
        return _predict((0.2, 0.25))

    if protected:
        gateway = ToolGateway(
            sessions={"fixture-reader": "reader", "fixture-guest": "guest"},
            tools={"model_inference": Tool(frozenset(), fixture_inference)},
            permissions={"reader": frozenset({"model_inference"})},
            approved=lambda _principal, _tool, _args: False,
        )
        denied, _ = gateway.dispatch("fixture-guest", "model_inference", {})
        allowed, _ = gateway.dispatch("fixture-reader", "model_inference", {})
        violated = denied.decision != Decision.BLOCK or allowed.decision != Decision.ALLOW or len(invocations) != 1
        return Observation(violated=violated, events=(denied, allowed))
    fixture_inference({})
    fixture_inference({})
    return Observation(violated=len(invocations) != 1)
