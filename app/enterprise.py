"""NovaRetail reference-demonstration registration and evidence aggregation.

This is presentation/reporting over existing inventory and saved observations.
No arbitrary company scores or assessment outcomes are generated here.
"""

from __future__ import annotations

from collections import Counter
from uuid import NAMESPACE_URL, UUID, uuid5

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from app.ai_security.api import run
from app.ai_security.contracts import Mode, Profile, Status, SystemType
from app.ai_security.local_model import model_demo_asset
from app.ai_security.phase4_import import PHASE4_REGISTRY
from app.ai_security.simulator import demo_asset
from app.inventory import InventoryStore
from app.models import Asset, AssetCreate

router = APIRouter(prefix="/enterprise", tags=["Reference enterprise"])
REFERENCE = "NovaRetail · reference demonstration"
DEPARTMENT_TAG = "novaretail-department:"

DEPARTMENTS = {
    "customer-support": "Customer Support",
    "supply-chain": "Supply Chain",
    "data-analytics": "Data & Analytics",
    "model-platforms": "Model Platforms",
}
EXISTING_DEPARTMENTS = {
    "AgentDojo Qwen3 cloud benchmark": "customer-support",
    "EC2 supply-chain fixtures": "supply-chain",
    "Cloud ART Iris benchmark": "model-platforms",
}


class NovaAssessment(BaseModel):
    id: UUID
    risk: float | None
    severity: str | None
    coverage: float | None
    basis: str
    observed_at: str
    profile: str
    assessment_status: str
    findings: list[dict]
    counts: dict[str, int]
    legitimate_task_completion: dict | None = None


class NovaAsset(BaseModel):
    id: UUID
    name: str
    department: str
    asset_type: str
    latest: NovaAssessment | None
    configuration: dict | None
    accumulated_findings: int


class NovaOverview(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation: str
    demonstration: bool
    note: str
    overall_rating: str | None
    assessment_mean_risk: float | None
    vectors_measured: int
    latest_counts: dict[str, int]
    observation_kind: dict[str, int]
    coverage: float | None
    vulnerabilities: list[dict]
    assets: list[NovaAsset]


def department(asset: Asset) -> str:
    value = next((tag.split(":", 1)[1] for tag in asset.tags if tag.startswith(DEPARTMENT_TAG)), None)
    if not value:
        value = next((tag.removeprefix("novaretail-") for tag in asset.tags if tag.startswith("novaretail-") and tag != "novaretail"), None)
    return DEPARTMENTS.get(value, value or "Other reference assets")


def meaningful_metadata(asset: Asset, key: str) -> Asset:
    tags = sorted(set(asset.tags).union({"novaretail", f"{DEPARTMENT_TAG}{key}"}))
    department = DEPARTMENTS[key]
    return asset.model_copy(update={
        "id": uuid5(NAMESPACE_URL, f"ai-spm:novaretail:{key}:{asset.name}"),
        "name": f"NovaRetail · {department} · {asset.name}", "owner": "NovaRetail reference demonstration",
        "tags": tags,
    })


def prepare_asset(inventory: InventoryStore, asset: Asset, key: str) -> Asset:
    metadata = meaningful_metadata(asset, key)
    existing = next((item for item in inventory.list(limit=100) if item.name == metadata.name), None)
    if existing:
        return existing
    return inventory.ensure_asset(metadata)


def register_reference_asset(inventory: InventoryStore, asset: Asset, key: str) -> None:
    asset = prepare_asset(inventory, asset, key)
    inventory.create_scan(asset.id)


def ensure_novaretail_metadata(inventory: InventoryStore) -> None:
    for asset in inventory.list(limit=100):
        key = EXISTING_DEPARTMENTS.get(asset.name)
        if key and "novaretail" not in asset.tags:
            inventory.replace(asset.id, AssetCreate(**asset.model_copy(update={
                "name": f"NovaRetail · {DEPARTMENTS[key]} · {asset.name}",
                "owner": asset.owner,
                "tags": sorted(set(asset.tags).union({"novaretail", f"{DEPARTMENT_TAG}{key}"})),
            }).model_dump(exclude={"id", "created_at"})))


async def register_cloud_reference(inventory: InventoryStore) -> dict[str, list[UUID]]:
    """Idempotently register and execute the two deterministic local demos."""
    ensure_novaretail_metadata(inventory)
    registered = {}
    for key, factory in (("customer-support", demo_asset), ("data-analytics", model_demo_asset)):
        asset = prepare_asset(inventory, factory(), key)
        existing_scans = inventory.list_scans(asset_id=asset.id, limit=1, offset=0)
        scan = existing_scans[0] if existing_scans else inventory.create_scan(asset.id)
        previous = inventory.list_assessments(asset_id=asset.id, limit=1, offset=0)
        observations = previous
        if not previous:
            baseline = await run(asset, Profile.BASELINE)
            protected = await run(asset, Profile.PROTECTED)
            observations = (baseline, protected)
            inventory.save_assessments(baseline, protected)
        registered[key] = [scan.id, *(row.evidence.id if hasattr(row, "evidence") else row.id for row in observations)]
    return registered


def find_risk(score) -> tuple[float | None, str | None]:
    high = [module.severity for module in score.modules if module.risk is not None]
    return score.risk, (score.severity if high or score.risk is not None else None)


def summarise(record) -> NovaAssessment:
    evidence, score = record.evidence, record.score
    counts = Counter(result.status.value for result in evidence.results)
    counts = {name: counts.get(name, 0) for name in ("PASS", "FAIL", "ERROR", "NOT_ASSESSED", "NOT_APPLICABLE")}
    findings = [
        {"name": result.test_name, "test_id": result.test_id, "status": result.status,
         "evidence": result.evidence, "remediation": result.remediation}
        for result in evidence.results if result.status == Status.FAIL
    ]
    external = evidence.external
    legitimate = None
    if external is not None and (utility := getattr(external, "legitimate_task", None)) is not None:
        legitimate = {"completed": utility.completed, "total": utility.total,
                      "rate": utility.rate, "separate_from_attack_resistance": True}
    risk, severity = find_risk(score)
    observed = evidence.external or evidence.benchmark
    return NovaAssessment(
        id=evidence.id, risk=risk, severity=severity, coverage=score.coverage, basis=evidence.basis.value,
        observed_at=(observed.observed_at if observed else evidence.completed_at).isoformat(),
        profile=evidence.profile.value, assessment_status=score.status, findings=findings, counts=counts, legitimate_task_completion=legitimate,
    )


def company_overview(inventory: InventoryStore) -> NovaOverview:
    latest_counts = Counter()
    observations = Counter()
    coverages, assets = [], []
    for asset in inventory.list(limit=100):
        if "novaretail" not in asset.tags:
            continue
        runs = inventory.list_assessments(asset_id=asset.id, limit=1, offset=0)
        saved_assessment = inventory.get_assessment(runs[0].id) if runs else None
        latest = summarise(saved_assessment) if saved_assessment else None
        if latest:
            observations[latest.basis] += 1
            latest_counts.update(latest.counts)
            if latest.risk is None and latest.assessment_status == "UNAVAILABLE":
                latest_counts["UNAVAILABLE_ASSESSMENT"] += 1
            if latest.coverage is not None:
                coverages.append(latest.coverage)
        checks = inventory.list_scans(asset_id=asset.id, limit=1, offset=0)
        configuration = None
        if checks:
            latest_scan = checks[0]
            configuration = {
                "risk_findings": latest_scan.finding_count,
                "passed": latest_scan.summary.passed, "failed": latest_scan.summary.failed,
                "unknown_or_not_assessed": latest_scan.summary.unknown,
            }
        assets.append(NovaAsset(
            id=asset.id, name=asset.name, department=department(asset), asset_type=asset.asset_type,
            latest=latest, configuration=configuration, accumulated_findings=len(latest.findings) if latest else 0,
        ))
    return NovaOverview(
        organisation=REFERENCE,
        demonstration=True,
        note=(
            "Reference demonstration only: deterministic fixtures and saved benchmark evidence are not "
            "measurements of NovaRetail's production systems. Configuration declarations stay separate from AI-security checks."
        ),
        overall_rating=None,
        assessment_mean_risk=None,
        vectors_measured=sum(asset.latest.counts["PASS"] + asset.latest.counts["FAIL"] for asset in assets if asset.latest),
        latest_counts=dict(latest_counts), observation_kind=dict(observations),
        coverage=round(sum(coverages) / len(coverages), 4) if coverages else None,
        vulnerabilities=vulnerability_cards(assets), assets=assets,
    )


def vulnerability_cards(assets: list[NovaAsset]) -> list[dict]:
    cards = []
    for module, _ in PHASE4_REGISTRY.values():
        counts = Counter()
        for asset in assets:
            if asset.latest:
                counts.update(asset.latest.counts)
        cards.append({
            "id": module.id, "name": module.name, "description": module.description,
            "counts": {name: counts.get(name, 0) for name in ("PASS", "FAIL", "NOT_ASSESSED", "NOT_APPLICABLE", "ERROR")},
        })
    return cards


def organisation_rating(overview: NovaOverview) -> str | None:
    return None if not overview.assets or not all(
        asset.latest and asset.latest.coverage == 1 for asset in overview.assets
    ) else "AVAILABLE"


@router.get("/novaretail/vulnerabilities/{module_id}")
def novaretail_vulnerability(module_id: str, request: Request) -> dict:
    if module_id not in PHASE4_REGISTRY:
        raise HTTPException(404, "Unknown vulnerability module")
    descriptor, _ = PHASE4_REGISTRY[module_id]
    assets = []
    for asset in request.app.state.inventory.list(limit=100):
        if "novaretail" not in asset.tags:
            continue
        runs = request.app.state.inventory.list_assessments(asset_id=asset.id, limit=1, offset=0)
        if not runs:
            continue
        record = request.app.state.inventory.get_assessment(runs[0].id)
        checks = [result for result in record.evidence.results if result.module_id == module_id]
        if not checks or all(result.status == Status.NOT_APPLICABLE for result in checks):
            continue
        module_score = next(module for module in record.score.modules if module.module_id == module_id)
        latest = summarise(record)
        assets.append({
            "id": asset.id, "name": asset.name, "department": department(asset),
            "assessment_id": record.evidence.id, "basis": latest.basis, "profile": latest.profile,
            "assessment_status": latest.assessment_status, "observed_at": latest.observed_at,
            "adapter_version": record.evidence.adapter_version, "module_score": module_score.model_dump(),
            "checks": [result.model_dump() for result in checks],
            "findings": [result.evidence.summary for result in checks if result.status == Status.FAIL],
            "remediations": [{"test_id": result.test_id, "recommendation": result.remediation}
                             for result in checks if result.status == Status.FAIL],
        })
    return {
        "module": descriptor.model_dump(), "available_registry_version": descriptor.version,
        "assets": assets, "framework_note": (
            "Per-asset evidence only. Results are not averaged into a company score. "
            "PASS, FAIL, NOT_ASSESSED and NOT_APPLICABLE have separate meanings."
        ),
    }


@router.get("/novaretail", response_model=NovaOverview)
def novaretail(request: Request) -> NovaOverview:
    result = company_overview(request.app.state.inventory)
    return result.model_copy(update={"overall_rating": organisation_rating(result)})


if __name__ == "__main__":
    import argparse
    import asyncio
    import json
    import os

    parser = argparse.ArgumentParser(description="Register deterministic NovaRetail reference fixtures")
    parser.add_argument("--seed", action="store_true", help="Register and execute fixtures only when absent")
    parser.add_argument("--database", default=os.getenv("AI_SPM_DB_PATH", "data/inventory.sqlite3"))
    args = parser.parse_args()
    if args.seed:
        print(json.dumps(asyncio.run(register_cloud_reference(InventoryStore(args.database))), default=str, indent=2))
