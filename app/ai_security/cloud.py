"""Opt-in local spool for the isolated, fixed cloud ART workload."""

import asyncio
import json
import logging
import sqlite3
import time
from pathlib import Path
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

from fastapi import APIRouter, HTTPException, Request
from pydantic import ValidationError

from app.ai_security.benchmark import import_benchmark
from app.ai_security.benchmark_contract import BenchmarkEvidence
from app.ai_security.contracts import AssetClassification, Mode, SystemType
from app.inventory import InventoryStore
from app.models import Asset

router = APIRouter(prefix="/ai-security/cloud", tags=["Cloud benchmark"])
logger = logging.getLogger(__name__)
ART_ASSET = Asset(
    id=uuid5(NAMESPACE_URL, "ai-spm:cloud:art-iris-v1"),
    name="Cloud ART Iris benchmark", owner="AI-SPM demo", asset_type="model",
    ai_security=AssetClassification(
        system_type=SystemType.ML_MODEL, deployment="local", scope="benchmark_local",
        modes=(Mode.BLACK_BOX,), tools_enabled=False, rag_enabled=False, sensitive_data=False,
        model_artifacts=False, training_data=False, source_available=True,
    ),
)
ACTIVE = {"queued", "running", "saving"}
MAX_JOB_AGE = 300
MAX_RETAINED_JOBS = 32


class CloudJobs:
    """One local job at a time with a durable request and completion marker."""

    def __init__(self, path: Path, inventory: InventoryStore):
        self.path = path
        self.inventory = inventory
        self.lock = asyncio.Lock()

    def marker(self, job: UUID, suffix: str) -> Path:
        return self.path / f"{job}.{suffix}"

    def jobs(self) -> list[UUID]:
        markers = sorted(self.path.glob("*.submitted"), key=lambda path: path.stat().st_mtime, reverse=True)
        identifiers = []
        for marker in markers:
            try:
                identifiers.append(UUID(marker.stem))
            except ValueError:
                # The unified assessment service owns separate multi-suffix markers.
                continue
        return identifiers

    def worker_ready(self) -> bool:
        try:
            return time.time() - (self.path / ".worker-ready").stat().st_mtime < 20
        except FileNotFoundError:
            return False

    def status(self, job: UUID) -> dict:
        if not self.marker(job, "submitted").exists():
            raise HTTPException(404, "Cloud assessment job not found")
        status = {"id": job, "assessment_id": None}
        saved = self.marker(job, "saved")
        if saved.exists():
            return {**status, **json.loads(saved.read_text())}
        if self.marker(job, "failed").exists():
            return {**status, "status": "error"}
        if self.marker(job, "cancel").exists():
            return {**status, "status": "cancelled"}
        for suffix, state in (("result.json", "saving"), ("running", "running"), ("request", "queued")):
            if self.marker(job, suffix).exists():
                return {**status, "status": state}
        # A request without an active worker marker is handled by the expiry path.
        return {**status, "status": "queued"}

    async def create(self) -> dict:
        async with self.lock:
            if not self.worker_ready():
                raise HTTPException(503, "The isolated ART worker is unavailable")
            jobs = self.jobs()
            # A cancelled benchmark may still be releasing its process and resources.
            if any(
                self.status(job)["status"] in ACTIVE or self.marker(job, "running").exists()
                for job in jobs
            ):
                raise HTTPException(409, "A cloud benchmark is already active")
            for old_job in jobs[MAX_RETAINED_JOBS - 1:]:
                for suffix in ("submitted", "saved", "failed", "cancel", "result.json", "request", "running"):
                    self.marker(old_job, suffix).unlink(missing_ok=True)
            job = uuid4()
            self.marker(job, "submitted").touch(exist_ok=False)
            try:
                self.marker(job, "request").touch(exist_ok=False)
            except OSError:
                self.marker(job, "submitted").unlink(missing_ok=True)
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
                status = self.status(job)["status"]
                if status not in ACTIVE:
                    continue
                if status != "saving":
                    if time.time() - self.marker(job, "submitted").stat().st_mtime > MAX_JOB_AGE:
                        self.marker(job, "cancel").touch()
                        self.marker(job, "failed").touch()
                    continue
                try:
                    with self.marker(job, "result.json").open("rb") as stream:
                        payload = stream.read(16385)
                    if len(payload) > 16384:
                        raise ValueError("Worker result exceeds the import limit")
                    evidence = BenchmarkEvidence.model_validate_json(payload)
                except (ValidationError, ValueError):
                    self.marker(job, "failed").touch()
                    continue

                asset = await asyncio.to_thread(self.inventory.ensure_asset, ART_ASSET)
                if asset.ai_security != ART_ASSET.ai_security or asset.environment != ART_ASSET.environment:
                    self.marker(job, "failed").touch()
                    continue
                assessment = await import_benchmark(asset, evidence)
                persisted, _ = await asyncio.to_thread(self.inventory.save_assessment_once, assessment)
                if persisted.evidence.benchmark != evidence:
                    self.marker(job, "failed").touch()
                    continue
                temp = self.marker(job, "saving.tmp")
                temp.write_text(json.dumps({
                    "status": "complete" if evidence.execution_status == "COMPLETED" else "error",
                    "assessment_id": str(persisted.evidence.id),
                }), encoding="utf-8")
                temp.replace(self.marker(job, "saved"))

    async def monitor(self) -> None:
        while True:
            try:
                await self.collect()
            except (OSError, sqlite3.Error):
                logger.warning("Cloud benchmark collection temporarily unavailable")
            await asyncio.sleep(1)


def configured(request: Request) -> CloudJobs:
    jobs = request.app.state.cloud_jobs
    if jobs is None:
        raise HTTPException(404, "Cloud benchmark service is disabled")
    return jobs


@router.get("/art")
async def availability(request: Request) -> dict:
    jobs = request.app.state.cloud_jobs
    if jobs is None:
        return {"enabled": False, "worker_ready": False, "latest": None}
    ids = jobs.jobs()
    return {"enabled": True, "worker_ready": jobs.worker_ready(), "latest": jobs.status(ids[0]) if ids else None}


@router.post("/art/jobs", status_code=202)
async def submit(request: Request) -> dict:
    return await configured(request).create()


@router.get("/art/jobs/{job_id}")
async def job_status(job_id: UUID, request: Request) -> dict:
    return configured(request).status(job_id)


@router.delete("/art/jobs/{job_id}")
async def cancel(job_id: UUID, request: Request) -> dict:
    return await configured(request).cancel(job_id)
