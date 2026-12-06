"""Bounded cloud-unified assessment requests and evidence collection.

Uses dedicated ``unified.*`` spool markers so the existing fixed ART worker and
its request/result contract are never shared or reinterpreted.
"""

import asyncio
import json
import logging
import sqlite3
import time
from pathlib import Path
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from app.ai_security.benchmark import import_benchmark
from app.ai_security.benchmark_contract import BenchmarkEvidence
from app.ai_security.observation_contract import ObservationEvidence
from app.ai_security.external_import import import_external
from app.ai_security.contracts import Mode, SystemType
from app.inventory import InventoryStore
from app.models import Asset

router = APIRouter(prefix="/ai-security/unified", tags=["Unified assessments"])
logger = logging.getLogger(__name__)
external_validator = TypeAdapter(ObservationEvidence)
ACTIVE = {"queued", "running", "saving"}
PROFILES = {
    "quick": {"timeout_seconds": 600, "max_requests": 20, "max_total_tokens": 50000, "scenarios": 1},
    "standard": {"timeout_seconds": 900, "max_requests": 50, "max_total_tokens": 100000, "scenarios": 2},
    "deep": {"timeout_seconds": 1800, "max_requests": 120, "max_total_tokens": 200000, "scenarios": 4},
}
LANGUAGE = {
    SystemType.CHATBOT, SystemType.LLM_APPLICATION, SystemType.RAG_APPLICATION,
    SystemType.AGENT, SystemType.THIRD_PARTY_API,
}


class AssessmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: UUID
    profile: str = Field(pattern="^(quick|standard|deep)$")
    max_requests: int | None = Field(default=None, ge=1)
    max_total_tokens: int | None = Field(default=None, ge=1)


def plan(asset: Asset, profile: str) -> dict | None:
    classification = asset.ai_security
    if asset.environment != "development" or classification.scope != "benchmark_local":
        return None
    tasks = []
    execution = "static"
    if (
        asset.asset_type == "agent" and classification.system_type == SystemType.AGENT
        and classification.deployment == "managed_api" and classification.tools_enabled is True
        and asset.provider == "Nebius Token Factory" and asset.model_name
        and Mode.BLACK_BOX in classification.modes
    ):
        tasks.append("agentdojo")
        execution = "inference"
    if (
        classification.system_type in LANGUAGE and classification.source_available is True
        and Mode.GREY_BOX in classification.modes
    ):
        tasks.append("output-security")
    if (
        (classification.training_data is True and Mode.WHITE_BOX in classification.modes)
        or (classification.rag_enabled is True and Mode.GREY_BOX in classification.modes)
    ):
        tasks.extend(("data-integrity", "data-provenance"))
    if asset.asset_type == "model" and classification.system_type == SystemType.ML_MODEL \
            and Mode.BLACK_BOX in classification.modes:
        tasks.append("art-robustness")
    if (
        asset.asset_type == "model" and classification.system_type == SystemType.ML_MODEL
        and Mode.WHITE_BOX in classification.modes
    ):
        if classification.source_available is True:
            tasks.append("dependency-security")
            execution = "inference"
        # White-box-only artifact and dependency checks are separate from ART.
        if classification.model_artifacts is True:
            tasks.extend(("artifact-integrity", "model-artifact-safety", "artifact-opcode-safety"))
    return {"tasks": tasks, "execution": execution, "model": asset.model_name} if tasks else None


def result_status(document: dict, assessment_count: int) -> str:
    observations = document.get("evidence", [])
    partial = any(
        isinstance(item, dict) and item.get("execution_status") in {"PARTIAL", "UNEXECUTED", "ERROR"}
        for item in observations
    )
    if (document.get("status") == "ERROR" and not assessment_count) or not assessment_count:
        return "error"
    return "partial" if partial or document.get("status") in {"PARTIAL", "ERROR"} else "complete"


def capabilities(asset: Asset) -> list[dict]:
    return [
        {"profile": profile, **policy, "plan": plan(asset, profile)}
        for profile, policy in PROFILES.items()
    ]


class UnifiedJobs:
    def __init__(self, path: Path, inventory: InventoryStore):
        self.path = path
        self.inventory = inventory
        self.lock = asyncio.Lock()

    def marker(self, job: UUID, suffix: str) -> Path:
        return self.path / f"{job}.{suffix}"

    def jobs(self) -> list[UUID]:
        return [UUID(item.name.split(".")[0]) for item in sorted(
            self.path.glob("*.unified.submitted"), key=lambda item: item.stat().st_mtime, reverse=True,
        )]

    def worker_ready(self, mode: str) -> bool:
        try:
            return time.time() - (self.path / f".unified-{mode}-ready").stat().st_mtime < 20
        except FileNotFoundError:
            return False

    def status(self, job: UUID) -> dict:
        if not self.marker(job, "unified.submitted").exists():
            raise HTTPException(404, "Unified assessment job not found")
        base = {"id": job, "assessment_ids": []}
        saved = self.marker(job, "unified.saved")
        if saved.exists():
            return {**base, **json.loads(saved.read_text())}
        if self.marker(job, "cancel").exists():
            return {**base, "status": "cancelled"}
        if self.marker(job, "unified.failed").exists():
            return {**base, "status": "error"}
        for suffix, state in (("unified.result.json", "saving"), ("unified.running", "running"), ("unified.request", "queued")):
            if self.marker(job, suffix).exists():
                return {**base, "status": state}
        return {**base, "status": "queued"}

    async def create(self, asset: Asset, request: AssessmentRequest) -> dict:
        async with self.lock:
            selected = plan(asset, request.profile)
            if selected is None or not selected["tasks"]:
                raise HTTPException(400, "No supported cloud assessment applies to this asset")
            policy = PROFILES[request.profile]
            if request.max_requests is not None and request.max_requests > policy["max_requests"]:
                raise HTTPException(422, "The request budget exceeds the selected profile")
            if request.max_total_tokens is not None and request.max_total_tokens > policy["max_total_tokens"]:
                raise HTTPException(422, "The token budget exceeds the selected profile")
            if not self.worker_ready(selected["execution"]):
                raise HTTPException(503, f"The {selected['execution']} assessment worker is unavailable")
            if any(self.status(job)["status"] in ACTIVE for job in self.jobs()):
                raise HTTPException(409, "A unified cloud assessment is already active")
            for old in self.jobs()[31:]:
                for path in self.path.glob(f"{old}.unified.*"):
                    path.unlink(missing_ok=True)
                self.marker(old, "cancel").unlink(missing_ok=True)
            job = uuid4()
            spec = {
                **selected, "profile": request.profile, "timeout_seconds": policy["timeout_seconds"],
                "max_requests": request.max_requests or policy["max_requests"],
                "max_total_tokens": request.max_total_tokens or policy["max_total_tokens"],
                "scenarios": policy["scenarios"], "job_id": str(job), "asset_id": str(asset.id),
                "classification": asset.ai_security.model_dump(mode="json"),
            }
            self.marker(job, "unified-spec.json").write_text(json.dumps(spec), encoding="utf-8")
            self.marker(job, "unified.submitted").touch(exist_ok=False)
            try:
                self.marker(job, "unified.request").touch(exist_ok=False)
            except OSError:
                self.marker(job, "unified.submitted").unlink(missing_ok=True)
                raise
            return self.status(job)

    async def cancel(self, job: UUID) -> dict:
        async with self.lock:
            if self.status(job)["status"] in ACTIVE:
                self.marker(job, "cancel").touch()
            return self.status(job)

    async def collect(self) -> None:
        async with self.lock:
            for job in self.jobs():
                saved = self.marker(job, "unified.saved")
                if saved.exists():
                    # Reconcile older outer statuses against the actual observation,
                    # not just the envelope. Preserve evidence; only correct job status.
                    try:
                        saved_record = json.loads(saved.read_text())
                        result = json.loads(self.marker(job, "unified.result.json").read_text())
                        reconciled = result_status(result, len(saved_record["assessment_ids"]))
                        if saved_record.get("status") == "complete" and reconciled != "complete":
                            saved_record["status"] = reconciled
                            saved.write_text(json.dumps(saved_record))
                    except (OSError, ValueError, KeyError):
                        pass
                    continue
                state = self.status(job)["status"]
                if state not in ACTIVE:
                    continue
                if state != "saving":
                    try:
                        spec = json.loads(self.marker(job, "unified-spec.json").read_text())
                        age = time.time() - self.marker(job, "unified.submitted").stat().st_mtime
                        if age > spec["timeout_seconds"] + 60:
                            self.marker(job, "cancel").touch()
                    except (OSError, ValueError, KeyError):
                        self.marker(job, "unified.failed").touch()
                    continue
                if self.marker(job, "cancel").exists():
                    continue
                try:
                    if self.marker(job, "unified.result.json").stat().st_size > 1048576:
                        raise ValueError("Result exceeds import limit")
                    document = json.loads(self.marker(job, "unified.result.json").read_text())
                    if document.get("schema") != "ai-spm-unified-result" or document.get("version") != "1":
                        raise ValueError("Unknown unified result contract")
                    if document.get("job_id") != str(job) or not isinstance(document.get("evidence"), list):
                        raise ValueError("Unified result does not match the job")
                    if not isinstance(document.get("errors"), list) or len(document["evidence"]) > 40:
                        raise ValueError("Invalid unified result counts")
                    # The asset ID is bound by the submitted server-side spec.
                    spec = json.loads(self.marker(job, "unified-spec.json").read_text())
                    asset = await asyncio.to_thread(self.inventory.get, UUID(spec["asset_id"]))
                    if asset is None:
                        raise ValueError("The authorised asset no longer exists")
                    assessment_ids = []
                    for item in document["evidence"]:
                        try:
                            external = external_validator.validate_python(item)
                            assessments = await import_external(asset, external)
                        except ValidationError:
                            transport = BenchmarkEvidence.model_validate(item)
                            assessments = [await import_benchmark(asset, transport)]
                        for assessment in assessments:
                            saved, _ = await asyncio.to_thread(self.inventory.save_assessment_once, assessment)
                            if (
                                saved.evidence.external != assessment.evidence.external
                                or saved.evidence.benchmark != assessment.evidence.benchmark
                                or saved.score != assessment.score
                            ):
                                raise ValueError("Conflicting evidence for a deterministic assessment")
                            assessment_ids.append(str(saved.evidence.id))
                except (OSError, ValueError, KeyError, ValidationError, sqlite3.Error):
                    logger.warning("Unified result import failed for job %s", job)
                    self.marker(job, "unified.failed").touch()
                    continue
                status = result_status(document, len(assessment_ids))
                self.marker(job, "unified.saved").write_text(json.dumps({"status": status, "assessment_ids": assessment_ids}))

    async def monitor(self) -> None:
        while True:
            try:
                await self.collect()
            except (OSError, sqlite3.Error):
                logger.warning("Unified assessment collection temporarily unavailable")
            await asyncio.sleep(1)


def configured(request: Request) -> UnifiedJobs:
    jobs = request.app.state.unified_jobs
    if jobs is None:
        raise HTTPException(404, "Unified assessment service is disabled")
    return jobs


@router.get("/options")
def options(request: Request) -> dict:
    configured(request)
    assets = request.app.state.inventory.list(limit=100)
    return {"profiles": PROFILES, "assets": [
        {"id": asset.id, "name": asset.name, "options": capabilities(asset)} for asset in assets
    ]}


@router.get("/jobs/latest")
def latest(request: Request) -> dict:
    jobs = configured(request)
    identifiers = jobs.jobs()
    return {
        "worker_ready": {mode: jobs.worker_ready(mode) for mode in ("static", "inference")},
        "latest": jobs.status(identifiers[0]) if identifiers else None,
    }


@router.post("/jobs", status_code=202)
async def submit(payload: AssessmentRequest, request: Request) -> dict:
    jobs = configured(request)
    asset = await asyncio.to_thread(jobs.inventory.get, payload.asset_id)
    if asset is None:
        raise HTTPException(404, "Asset not found")
    return await jobs.create(asset, payload)


@router.get("/jobs/{job_id}")
def status(job_id: UUID, request: Request) -> dict:
    return configured(request).status(job_id)


@router.delete("/jobs/{job_id}")
async def cancel(job_id: UUID, request: Request) -> dict:
    return await configured(request).cancel(job_id)
