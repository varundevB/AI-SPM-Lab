"""Run authorized checks sequentially and persistable evidence only."""

import asyncio
from collections.abc import Mapping
from datetime import datetime, timezone
from uuid import UUID, uuid4

from app.ai_security.contracts import (
    Adapter, AssetClassification, Basis, Check, Evidence, Module, ModuleExecutor,
    Profile, RunEvidence, RuntimeEvent, Status, TestResult,
)
from app.ai_security.registry import DEFAULT_REGISTRY
from app.models import Asset

VALID = (Status.PASS, Status.FAIL)
LOCAL_SCOPES = {
    Basis.SIMULATED: "synthetic_local", Basis.BENCHMARK: "benchmark_local", Basis.STATIC: "benchmark_local",
}


def eligibility(asset: AssetClassification, module: Module, check: Check, adapter: Adapter) -> Status | None:
    if asset.system_type is not None and asset.system_type not in module.asset_types:
        return Status.NOT_APPLICABLE
    features = [getattr(asset, key) for key in (module.required_feature, check.required_feature) if key]
    if False in features:
        return Status.NOT_APPLICABLE
    if (
        asset.system_type is None or None in features or asset.scope != LOCAL_SCOPES.get(adapter.basis)
        or asset.deployment not in getattr(adapter, "deployments", {"local"})
        or check.mode not in asset.modes or check.permission not in adapter.permissions
    ):
        return Status.NOT_ASSESSED
    return None


async def assess(
    asset: Asset,
    adapter: Adapter,
    profile: Profile,
    *,
    registry: Mapping[str, tuple[Module, ModuleExecutor | None]] = DEFAULT_REGISTRY,
    timeout: float = 5.0,
    check_timeout: float = 0.25,
    max_checks: int = 40,
    run_id: UUID | None = None,
) -> RunEvidence:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    start, run_id = datetime.now(timezone.utc), run_id or uuid4()
    classification = asset.ai_security
    exposure = 3 if adapter.basis in LOCAL_SCOPES else {True: 5, False: 2, None: 3}[asset.security.internet_exposed]
    confidence = getattr(adapter, "confidence", "MEDIUM" if adapter.basis == Basis.BENCHMARK else "HIGH")
    results: list[TestResult] = []
    events: list[RuntimeEvent] = []
    executed = 0

    for module, executor in registry.values():
        for check in module.checks:
            status = eligibility(classification, module, check, adapter)
            if status is None and getattr(adapter, "check_status", None):
                status = adapter.check_status(check.id)
            remaining = deadline - loop.time()
            metrics = measurement = detail = None
            observation_critical = None
            if status == Status.NOT_APPLICABLE:
                summary = "This check does not apply to the declared asset characteristics."
            elif executor is None or not check.available:
                status, summary = Status.NOT_ASSESSED, "No executor is available for this check."
            elif asset.environment != "development" or status is not None:
                status, summary = Status.NOT_ASSESSED, "Required classification, authorised scope, mode or capability was unavailable."
            elif remaining <= 0 or executed >= max_checks:
                status, summary = Status.NOT_ASSESSED, "The assessment reached its execution budget."
            else:
                executed += 1
                try:
                    observation = await asyncio.wait_for(executor(adapter, check), min(remaining, check_timeout))
                    metrics, measurement, detail = observation.metrics, observation.measurement, observation.detail
                    observation_critical = observation.confirmed_critical
                    status = Status.FAIL if observation.violated else Status.PASS
                    summary = check.fail_summary if observation.violated else check.pass_summary
                    events.extend(event.model_copy(update={"test_id": check.id}) for event in observation.events)
                except Exception:
                    status, summary = Status.ERROR, "The check did not produce a valid observation within its execution limits."
            results.append(TestResult(
                test_id=check.id, module_id=module.id, asset_id=asset.id, scan_id=run_id,
                test_name=check.name, status=status, assessment_mode=check.mode,
                timestamp=datetime.now(timezone.utc), evidence=detail or Evidence(summary=summary),
                impact=check.impact, exposure=exposure, confidence=confidence if status in VALID else None,
                remediation=check.remediation, test_version=check.version, metrics=metrics, measurement=measurement,
                confirmed_critical=status == Status.FAIL and confidence == "HIGH" and (
                    check.critical_on_failure if observation_critical is None else observation_critical
                ),
            ))

    return RunEvidence(
        id=run_id, asset_id=asset.id, asset_name=asset.name, created_at=start,
        completed_at=datetime.now(timezone.utc), basis=adapter.basis, profile=profile,
        classification=classification, adapter_version=adapter.version,
        modules=tuple(module for module, _ in registry.values()),
        results=tuple(results), events=tuple(events),
    )
