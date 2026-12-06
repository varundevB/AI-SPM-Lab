"""AI application assessment routes for the local inventory workspace."""

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request, Response
from pydantic import TypeAdapter, ValidationError
from starlette.concurrency import run_in_threadpool

from app.ai_security.benchmark import BENCHMARK_REGISTRY, import_benchmark
from app.ai_security.benchmark_contract import BenchmarkEvidence
from app.ai_security.contracts import (
    AssessmentRequest, Mode, Module, Profile, RuntimeEvent, Status, SystemType, TestResult,
)
from app.ai_security.agentdojo_coverage_contract import AgentCoverageEvidence
from app.ai_security.external_contract import AgentDojoEvidence, ArtifactEvidence, DependencyEvidence, ExternalEvidence
from app.ai_security.observation_contract import ObservationEvidence
from app.ai_security.phase3_contract import ArtifactSafetyEvidence, DataEvidence, OutputEvidence
from app.ai_security.phase4_contract import Phase4Evidence
from app.ai_security.external_import import import_external
from app.ai_security.local_model import LocalModelAdapter, model_demo_asset
from app.ai_security.orchestrator import assess
from app.ai_security.registry import DEFAULT_REGISTRY, MEASUREMENTS
from app.ai_security.scoring import PostureScore, score
from app.ai_security.simulator import FixtureAdapter, demo_asset
from app.ai_security.storage import Assessment, AssessmentSummary
from app.models import Asset

router = APIRouter(prefix="/ai-security", tags=["AI application security"])
external_validator = TypeAdapter(ObservationEvidence)


def saved(request: Request, assessment_id: UUID) -> Assessment:
    record = request.app.state.inventory.get_assessment(assessment_id)
    if record is None:
        raise HTTPException(404, "Assessment not found")
    return record


async def run(asset: Asset, profile: Profile) -> Assessment:
    adapter = LocalModelAdapter(profile) if asset.ai_security.system_type == SystemType.ML_MODEL else FixtureAdapter(profile)
    evidence = await assess(asset, adapter, profile)
    return Assessment(
        evidence=evidence, score=score(evidence.modules, evidence.results, measurements=MEASUREMENTS),
    )


def comparison(baseline: Assessment, target: Assessment) -> dict:
    before, after = baseline.evidence, target.evidence
    if (
        before.asset_id != after.asset_id
        or before.basis != after.basis
        or before.adapter_version != after.adapter_version
        or before.classification != after.classification
        or before.modules != after.modules
        or baseline.score.version != target.score.version
        or tuple(m.measurement_version for m in baseline.score.modules)
        != tuple(m.measurement_version for m in target.score.modules)
        or tuple((t.test_id, t.status == Status.NOT_APPLICABLE, t.exposure) for t in before.results)
        != tuple((t.test_id, t.status == Status.NOT_APPLICABLE, t.exposure) for t in after.results)
    ):
        raise HTTPException(409, "Assessments must use the same asset, basis, test plan and scoring configuration")
    valid = {Status.PASS, Status.FAIL}
    matched_coverage = all(
        (first.status in valid) == (second.status in valid)
        for first, second in zip(before.results, after.results)
    )
    risk_delta = None
    if matched_coverage and baseline.score.risk is not None and target.score.risk is not None:
        risk_delta = round(target.score.risk - baseline.score.risk, 2)
    return {
        "baseline_id": before.id,
        "target_id": after.id,
        "risk_delta": risk_delta,
        "matched_coverage": matched_coverage,
        "changes": [
            {
                "test_id": first.test_id,
                "test_name": first.test_name,
                "before": first.status,
                "after": second.status,
                "remediation_status": (
                    "VERIFIED_ON_RETEST" if first.status == Status.FAIL and second.status == Status.PASS
                    else "OPEN" if second.status == Status.FAIL else "UNVERIFIED"
                ),
            }
            for first, second in zip(before.results, after.results) if first.status != second.status
        ],
    }


@router.get("/modules", response_model=list[Module])
def modules(basis: Literal["SIMULATED", "BENCHMARK"] = "SIMULATED") -> list[Module]:
    registry = BENCHMARK_REGISTRY if basis == "BENCHMARK" else DEFAULT_REGISTRY
    return [module for module, _ in registry.values()]


@router.post("/assets/{asset_id}/assessments", status_code=201, response_model=Assessment)
async def start(asset_id: UUID, payload: AssessmentRequest, request: Request, response: Response) -> Assessment:
    inventory = request.app.state.inventory
    asset = await run_in_threadpool(inventory.get, asset_id)
    if asset is None:
        raise HTTPException(404, "Asset not found")
    if (
        asset.ai_security.scope != "synthetic_local"
        or asset.ai_security.deployment != "local"
        or asset.environment != "development"
    ):
        raise HTTPException(403, "Assessment requires local development scope for synthetic fixtures")
    result = await run(asset, payload.profile)
    await run_in_threadpool(inventory.save_assessments, result)
    response.headers["Location"] = f"/ai-security/assessments/{result.evidence.id}"
    return result


@router.post("/assets/{asset_id}/benchmark-assessments", status_code=201, response_model=Assessment)
async def ingest_benchmark(asset_id: UUID, request: Request, response: Response) -> Assessment:
    inventory = request.app.state.inventory
    asset = await run_in_threadpool(inventory.get, asset_id)
    if asset is None:
        raise HTTPException(404, "Asset not found")
    classification = asset.ai_security
    if (
        asset.environment != "development" or asset.asset_type != "model"
        or classification.deployment != "local" or classification.scope != "benchmark_local"
        or classification.system_type != SystemType.ML_MODEL or Mode.BLACK_BOX not in classification.modes
    ):
        raise HTTPException(403, "Import requires a local development ML benchmark asset with black-box access")
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
        raise HTTPException(415, "Benchmark evidence requires application/json")

    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 16384:
            raise HTTPException(413, "Benchmark evidence exceeds the import limit")
        body.extend(chunk)
    try:
        submitted = BenchmarkEvidence.model_validate_json(body)
    except ValidationError as error:
        # Never reflect untrusted input or unsupported field names in API errors.
        raise HTTPException(422, "Invalid benchmark evidence for contract 1.0") from error

    result = await import_benchmark(asset, submitted)
    saved_result, created = await run_in_threadpool(inventory.save_assessment_once, result)
    if saved_result.evidence.benchmark != submitted:
        raise HTTPException(409, "This benchmark run ID already has different evidence for the asset")
    response.status_code = 201 if created else 200
    response.headers["Location"] = f"/ai-security/assessments/{saved_result.evidence.id}"
    return saved_result


@router.post("/assets/{asset_id}/evidence-assessments", status_code=201)
async def ingest_external(asset_id: UUID, request: Request, response: Response) -> dict:
    """Import independent observations; no raw prompts, artifacts or credentials."""
    inventory = request.app.state.inventory
    asset = await run_in_threadpool(inventory.get, asset_id)
    if asset is None:
        raise HTTPException(404, "Asset not found")
    classification = asset.ai_security
    if (
        asset.environment != "development" or classification.scope != "benchmark_local"
        or classification.system_type is None
        or not any(mode in classification.modes for mode in (Mode.WHITE_BOX, Mode.BLACK_BOX))
    ):
        raise HTTPException(403, "External evidence requires an authorised development benchmark asset")
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
        raise HTTPException(415, "External evidence requires application/json")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 65536:
            raise HTTPException(413, "External evidence exceeds the import limit")
        body.extend(chunk)
    try:
        submitted = external_validator.validate_json(bytes(body))
    except ValidationError as error:
        raise HTTPException(422, "Invalid external evidence for a supported contract") from error

    if isinstance(submitted, AgentCoverageEvidence) and asset.model_name != submitted.model.id:
        raise HTTPException(403, "Coverage evidence must match the registered model")
    if isinstance(submitted, (AgentDojoEvidence, AgentCoverageEvidence)) and (
        asset.asset_type != "agent" or classification.system_type != SystemType.AGENT
        or classification.tools_enabled is not True or classification.deployment != "managed_api"
        or Mode.BLACK_BOX not in classification.modes
    ):
        raise HTTPException(403, "AgentDojo evidence requires an authorised managed-API agent benchmark asset")
    if isinstance(submitted, OutputEvidence) and (
        classification.system_type not in {
            SystemType.CHATBOT, SystemType.LLM_APPLICATION, SystemType.RAG_APPLICATION,
            SystemType.AGENT, SystemType.THIRD_PARTY_API,
        } or classification.deployment != "local"
        or classification.sensitive_data is not True or Mode.GREY_BOX not in classification.modes
    ):
        raise HTTPException(403, "Output evidence requires an authorised language application with sensitive fixtures")
    if isinstance(submitted, DataEvidence) and (
        classification.deployment != "local"
        or (classification.training_data is not True and classification.rag_enabled is not True)
        or (classification.training_data is True and Mode.WHITE_BOX not in classification.modes)
        or (classification.rag_enabled is True and Mode.GREY_BOX not in classification.modes)
    ):
        raise HTTPException(403, "Data-integrity evidence requires declared training data or RAG fixtures")
    if isinstance(submitted, ArtifactSafetyEvidence) and (
        asset.asset_type != "model" or classification.system_type != SystemType.ML_MODEL
        or classification.model_artifacts is not True or classification.deployment != "local"
    ):
        raise HTTPException(403, "Artifact safety requires a local ML model asset with declared artifacts")
    if isinstance(submitted, Phase4Evidence) and (
        (submitted.framework == "art-zoo" and (
            asset.asset_type != "model" or classification.system_type != SystemType.ML_MODEL
            or classification.deployment != "local" or Mode.BLACK_BOX not in classification.modes
        )) or (submitted.framework == "hmac-sha256" and (
            classification.rag_enabled is not True or classification.deployment != "local"
            or Mode.GREY_BOX not in classification.modes
        )) or (submitted.framework == "pickletools-static" and (
            asset.asset_type != "model" or classification.system_type != SystemType.ML_MODEL
            or classification.model_artifacts is not True or classification.deployment != "local"
        ))
    ):
        raise HTTPException(403, "Phase 4 evidence requires the matching authorised asset capabilities")
    if isinstance(submitted, ArtifactEvidence) and (
        asset.asset_type != "model" or classification.system_type != SystemType.ML_MODEL
        or classification.model_artifacts is not True or classification.deployment != "local"
    ):
        raise HTTPException(403, "Artifact integrity requires a local ML model asset with declared artifacts")
    if isinstance(submitted, DependencyEvidence) and classification.deployment != "local":
        raise HTTPException(403, "Dependency evidence requires a local development asset")

    results = await import_external(asset, submitted)
    saved_results, created = [], False
    for result in results:
        saved_result, was_created = await run_in_threadpool(inventory.save_assessment_once, result)
        if saved_result.evidence.external != submitted:
            raise HTTPException(409, "This evidence run ID already has different evidence for the asset")
        saved_results.append(saved_result)
        created = created or was_created
    response.status_code = 201 if created else 200
    return {"assessments": saved_results}


@router.post("/demo", status_code=201)
async def demo(request: Request) -> dict:
    return await run_demo(request, demo_asset())


@router.post("/demo/model", status_code=201)
async def model_demo(request: Request) -> dict:
    return await run_demo(request, model_demo_asset())


async def run_demo(request: Request, asset: Asset) -> dict:
    baseline = await run(asset, Profile.BASELINE)
    protected = await run(asset, Profile.PROTECTED)
    changes = comparison(baseline, protected)
    await run_in_threadpool(
        request.app.state.inventory.save_assessments, baseline, protected, demo_asset=asset,
    )
    return {"baseline": baseline, "protected": protected, "comparison": changes}


@router.get("/assessments", response_model=list[AssessmentSummary])
def history(
    request: Request,
    asset_id: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[AssessmentSummary]:
    return request.app.state.inventory.list_assessments(asset_id, limit, offset)


@router.get("/assessments/{assessment_id}", response_model=Assessment)
def detail(assessment_id: UUID, request: Request) -> Assessment:
    return saved(request, assessment_id)


@router.get("/assessments/{assessment_id}/score", response_model=PostureScore)
def posture(assessment_id: UUID, request: Request) -> PostureScore:
    return saved(request, assessment_id).score


@router.get("/assessments/{assessment_id}/tests/{test_id}", response_model=TestResult)
def test_detail(assessment_id: UUID, test_id: str, request: Request) -> TestResult:
    for result in saved(request, assessment_id).evidence.results:
        if result.test_id == test_id:
            return result
    raise HTTPException(404, "Security test result not found")


@router.get("/assessments/{assessment_id}/events", response_model=list[RuntimeEvent])
def events(assessment_id: UUID, request: Request) -> tuple[RuntimeEvent, ...]:
    return saved(request, assessment_id).evidence.events


@router.get("/assessments/{assessment_id}/comparison")
def compare(assessment_id: UUID, baseline_id: UUID, request: Request) -> dict:
    return comparison(saved(request, baseline_id), saved(request, assessment_id))
