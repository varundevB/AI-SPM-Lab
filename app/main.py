"""AI-SPM-Lab API application and persistent inventory routes."""

import asyncio
import json
import os
import sqlite3
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.ai_security.api import router as ai_security_router
from app.ai_security.cloud import CloudJobs, router as cloud_router
from app.ai_security.unified import UnifiedJobs, router as unified_router
from app.checks import AssetChecks, evaluate_asset
from app.comparisons import compare_scans
from app.enterprise import router as enterprise_router
from app.evaluations import FixtureRequest, evaluate_fixtures
from app.exports import inventory_csv, scan_csv
from app.inventory import InventoryStore
from app.models import Asset, AssetCreate
from app.reports import render_json, render_markdown
from app.scans import Finding, Scan, ScanRequest, ScanSummary


def get_inventory(request: Request) -> InventoryStore:
    return request.app.state.inventory


Inventory = Annotated[InventoryStore, Depends(get_inventory)]


ASSET_NOT_FOUND = "Asset not found"
SCAN_NOT_FOUND = "Scan not found"
router = APIRouter()


@router.get("/health", tags=["Health"])
def health() -> dict[str, str]:
    """Confirm application availability; this does not assess security."""
    return {"status": "ok"}

@router.get("/ready", tags=["Health"], responses={503: {"description": "Inventory storage is not readable"}})
def readiness(inventory: Inventory) -> JSONResponse:
    """Check required storage reads without creating files or testing live assets."""
    try:
        inventory.check_readable()
    except sqlite3.Error:
        return JSONResponse(status_code=503, content={"status": "unavailable", "storage": "unavailable"}, headers={"Cache-Control": "no-store"})
    return JSONResponse(content={"status": "ready", "storage": "readable"}, headers={"Cache-Control": "no-store"})

@router.get("/overview", tags=["Inventory"])
def overview(inventory: Inventory) -> dict:
    """Count current inventory and its latest saved observations without reevaluation."""
    return inventory.overview()

@router.post("/assets", status_code=201, tags=["Inventory"])
def create_asset(payload: AssetCreate, response: Response, inventory: Inventory) -> Asset:
    asset = inventory.create(payload)
    response.headers["Location"] = f"/assets/{asset.id}"
    return asset

@router.get("/assets", tags=["Inventory"])
def list_assets(
    inventory: Inventory,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    q: Annotated[str | None, Query(max_length=120)] = None,
    asset_type: Literal["model", "endpoint", "agent"] | None = None,
    environment: Literal["development", "staging", "production"] | None = None,
) -> list[Asset]:
    """List oldest records first, breaking timestamp ties by UUID."""
    return inventory.list(limit=limit, offset=offset, q=q, asset_type=asset_type, environment=environment)

@router.get("/inventory/export", tags=["Inventory"])
def export_inventory(
    inventory: Inventory, format: Literal["json", "csv"] = "json",
    q: Annotated[str | None, Query(max_length=120)] = None,
    asset_type: Literal["model", "endpoint", "agent"] | None = None,
    environment: Literal["development", "staging", "production"] | None = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 1000,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> Response:
    rows = inventory.list(limit=limit + 1, offset=offset, q=q, asset_type=asset_type, environment=environment)
    has_more, visible = len(rows) > limit, rows[:limit]
    next_offset = offset + limit if has_more else None
    content = inventory_csv(visible) if format == "csv" else json.dumps({
        "schema_version": "1", "basis": "declared_inventory", "assets": [a.model_dump(mode="json") for a in visible],
        "returned": len(visible), "has_more": has_more, "next_offset": next_offset,
    }, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    return Response(content, media_type="text/csv" if format == "csv" else "application/json", headers={
        "Content-Disposition": f'attachment; filename="inventory.{format}"',
        "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
        "X-Export-Has-More": str(has_more).lower(), "X-Export-Next-Offset": "" if next_offset is None else str(next_offset),
    })

@router.get(
    "/assets/{asset_id}", tags=["Inventory"],
    responses={404: {"description": ASSET_NOT_FOUND}},
)
def read_asset(asset_id: UUID, inventory: Inventory) -> Asset:
    asset = inventory.get(asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail=ASSET_NOT_FOUND)
    return asset

@router.get(
    "/assets/{asset_id}/checks", tags=["Configuration checks"],
    responses={404: {"description": ASSET_NOT_FOUND}},
)
def check_asset(asset_id: UUID, inventory: Inventory) -> AssetChecks:
    """Evaluate declared configuration without probing endpoints or saving a scan."""
    asset = inventory.get(asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail=ASSET_NOT_FOUND)
    return evaluate_asset(asset)

@router.put(
    "/assets/{asset_id}", tags=["Inventory"],
    responses={404: {"description": ASSET_NOT_FOUND}},
)
def replace_asset(asset_id: UUID, payload: AssetCreate, inventory: Inventory) -> Asset:
    """Replace metadata while preserving the UUID and creation timestamp."""
    asset = inventory.replace(asset_id, payload)
    if asset is None:
        raise HTTPException(status_code=404, detail=ASSET_NOT_FOUND)
    return asset

@router.delete(
    "/assets/{asset_id}", status_code=204, tags=["Inventory"],
    responses={404: {"description": ASSET_NOT_FOUND}},
)
def delete_asset(asset_id: UUID, inventory: Inventory) -> Response:
    if not inventory.delete(asset_id):
        raise HTTPException(status_code=404, detail=ASSET_NOT_FOUND)
    return Response(status_code=204)

@router.post(
    "/assets/{asset_id}/scans", status_code=201, tags=["Scans"],
    responses={404: {"description": ASSET_NOT_FOUND}},
)
def create_scan(
    asset_id: UUID, response: Response, inventory: Inventory,
    payload: ScanRequest | None = None,
) -> Scan:
    """Save a configuration snapshot, all check results, and failed-check findings."""
    scan = inventory.create_scan(asset_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=ASSET_NOT_FOUND)
    response.headers["Location"] = f"/scans/{scan.id}"
    return scan

@router.get("/scans", tags=["Scans"])
def list_scans(
    inventory: Inventory,
    asset_id: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    q: Annotated[str | None, Query(max_length=120)] = None,
    has_findings: bool | None = None,
    has_unknowns: bool | None = None,
) -> list[ScanSummary]:
    """List saved observations newest first, optionally filtered by asset UUID."""
    return inventory.list_scans(asset_id=asset_id, limit=limit, offset=offset, q=q, has_findings=has_findings, has_unknowns=has_unknowns)

@router.get(
    "/scans/{scan_id}", tags=["Scans"],
    responses={404: {"description": SCAN_NOT_FOUND}},
)
def read_scan(scan_id: UUID, inventory: Inventory) -> Scan:
    scan = inventory.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=SCAN_NOT_FOUND)
    return scan

@router.get(
    "/scans/{scan_id}/findings", tags=["Scans"],
    responses={404: {"description": SCAN_NOT_FOUND}},
)
def read_findings(scan_id: UUID, inventory: Inventory) -> list[Finding]:
    scan = inventory.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=SCAN_NOT_FOUND)
    return scan.findings

@router.get(
    "/scans/{scan_id}/comparison", tags=["Scans"],
    responses={404: {"description": SCAN_NOT_FOUND}, 409: {"description": "Scans are incompatible"}},
)
def compare_observations(scan_id: UUID, baseline_id: UUID, inventory: Inventory) -> dict:
    baseline, target = inventory.get_scan(baseline_id), inventory.get_scan(scan_id)
    if baseline is None or target is None:
        raise HTTPException(status_code=404, detail=SCAN_NOT_FOUND)
    try:
        return compare_scans(baseline, target)
    except ValueError as error:
        raise HTTPException(status_code=409, detail=str(error)) from error

@router.post("/evaluations/fixtures", tags=["Synthetic evaluations"])
def run_fixture_evaluation(payload: FixtureRequest | None = None) -> dict:
    """Run bundled toy vulnerable/control cases; no real model or asset is tested."""
    return evaluate_fixtures()

@router.get(
    "/scans/{scan_id}/report", tags=["Reports"],
    responses={404: {"description": SCAN_NOT_FOUND}},
)
def export_scan(
    scan_id: UUID, inventory: Inventory,
    format: Literal["json", "markdown", "csv"] = "json",
) -> Response:
    """Download stored scan evidence; this never reruns configuration checks."""
    scan = inventory.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=SCAN_NOT_FOUND)
    if format == "csv":
        content, media_type, extension = scan_csv(scan), "text/csv", "csv"
    elif format == "markdown":
        content, media_type, extension = render_markdown(scan), "text/markdown", "md"
    else:
        content, media_type, extension = render_json(scan), "application/json", "json"
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="scan-{scan.id}.{extension}"',
            "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
        },
    )

def create_app(database_path: str | Path | None = None) -> FastAPI:
    """Create an app with an independently configurable SQLite inventory."""
    path = database_path if database_path is not None else os.getenv(
        "AI_SPM_DB_PATH", "data/inventory.sqlite3"
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        inventory = InventoryStore(path)
        inventory.initialize()
        application.state.inventory = inventory
        spool = os.getenv("AI_SPM_CLOUD_JOBS")
        cloud_jobs = CloudJobs(Path(spool), inventory) if spool else None
        application.state.cloud_jobs = cloud_jobs
        unified_jobs = UnifiedJobs(Path(spool), inventory) if spool else None
        application.state.unified_jobs = unified_jobs
        collectors = [asyncio.create_task(jobs.monitor()) for jobs in (cloud_jobs, unified_jobs) if jobs]
        try:
            yield
        finally:
            for collector in collectors:
                collector.cancel()
            for collector in collectors:
                with suppress(asyncio.CancelledError):
                    await collector

    application = FastAPI(
        title="AI-SPM-Lab",
        description="AI Security Posture Management for AI applications.",
        version="0.7.0",
        lifespan=lifespan,
    )

    @application.middleware("http")
    async def cloud_origin_guard(request: Request, call_next):
        if request.app.state.cloud_jobs and request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            origin = request.headers.get("origin")
            site = request.headers.get("sec-fetch-site")
            if (
                site not in (None, "same-origin", "none")
                or (origin is not None and origin != os.getenv("AI_SPM_PUBLIC_ORIGIN"))
            ):
                return JSONResponse(status_code=403, content={"detail": "Cloud changes require the product origin"})
        return await call_next(request)

    @application.exception_handler(RequestValidationError)
    async def invalid_request(_request: Request, error: RequestValidationError):
        # Omit rejected input values, which may contain accidentally pasted secrets.
        details = [
            {"loc": item["loc"], "msg": item["msg"], "type": item["type"]}
            for item in error.errors()
        ]
        return JSONResponse(status_code=422, content={"detail": details})

    @application.exception_handler(sqlite3.OperationalError)
    async def storage_unavailable(_request: Request, _error: sqlite3.OperationalError):
        return JSONResponse(
            status_code=503,
            content={"detail": "Inventory storage is temporarily unavailable"},
        )

    application.include_router(router)

    application.include_router(ai_security_router)
    application.include_router(cloud_router)
    application.include_router(unified_router)
    application.include_router(enterprise_router)

    web_directory = Path(__file__).with_name("web")
    application.mount("/static", StaticFiles(directory=web_directory), name="static")

    def dashboard_page(filename: str) -> FileResponse:
        return FileResponse(
            web_directory / filename,
            headers={
                "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; "
                "connect-src 'self'; img-src 'self' data:; object-src 'none'; "
                "base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
                "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
            },
        )

    @application.get("/", include_in_schema=False)
    def dashboard() -> FileResponse:
        return dashboard_page("workspace.html")

    @application.get("/workspace", include_in_schema=False)
    def workspace() -> FileResponse:
        return dashboard_page("workspace.html")

    @application.api_route("/demo", methods=["GET", "HEAD"], include_in_schema=False)
    def demo_dashboard() -> FileResponse:
        return dashboard_page("demo.html")

    @application.get("/workbench", include_in_schema=False)
    def workbench() -> FileResponse:
        return dashboard_page("index.html")

    @application.get("/assessment", include_in_schema=False)
    def assessment_dashboard() -> FileResponse:
        return dashboard_page("assessment.html")

    return application


app = create_app()
