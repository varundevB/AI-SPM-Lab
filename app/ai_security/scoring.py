"""Deterministic product risk methodology, version 1.0."""

from collections import Counter
from collections.abc import Callable, Mapping
from typing import Literal

from pydantic import BaseModel

from app.ai_security.contracts import Module, Status, TestResult

VERSION = "1.0"
Measurement = Callable[[tuple[TestResult, ...]], float]
Severity = Literal["Low", "Moderate", "High", "Very High", "Critical"]


class ModuleScore(BaseModel):
    module_id: str
    weight: float
    planned: int
    executed: int
    passed: int
    failed: int
    errors: int
    unassessed: int
    not_applicable: int
    coverage: float | None
    failure_rate: float | None
    measurement: float | None
    measurement_version: str
    impact: int | None
    exposure: int | None
    confidence: str | None
    risk: float | None
    severity: Severity | None


class PostureScore(BaseModel):
    version: str = VERSION
    status: Literal["AVAILABLE", "PROVISIONAL", "UNAVAILABLE"]
    risk: float | None
    posture: float | None
    coverage: float | None
    assessed_modules: int
    applicable_modules: int
    confirmed_critical: int
    severity: Severity | None
    modules: tuple[ModuleScore, ...]


def severity(risk: float | None) -> Severity | None:
    if risk is None:
        return None
    return ("Low", "Moderate", "High", "Very High", "Critical")[min(int(risk // 20), 4)]


def score(
    modules: tuple[Module, ...],
    results: tuple[TestResult, ...],
    *,
    measurements: Mapping[str, tuple[str, Measurement]] | None = None,
) -> PostureScore:
    grouped: dict[str, list[TestResult]] = {}
    for result in results:
        grouped.setdefault(result.module_id, []).append(result)
    scores = tuple(
        score_module(module, grouped.get(module.id, []), (measurements or {}).get(module.id))
        for module in modules
    )
    applicable = [entry for entry in scores if entry.planned]
    assessed = [entry for entry in applicable if entry.risk is not None]
    applicable_weight = sum(entry.weight for entry in applicable)
    assessed_weight = sum(entry.weight for entry in assessed)
    coverage = (
        round(sum(entry.weight * entry.executed / entry.planned for entry in applicable) / applicable_weight, 4)
        if applicable else None
    )
    risk = (
        round(sum(entry.weight * entry.risk for entry in assessed) / assessed_weight, 2)
        if assessed else None
    )
    return PostureScore(
        status="UNAVAILABLE" if risk is None else "AVAILABLE" if all(
            entry.executed == entry.planned for entry in applicable
        ) else "PROVISIONAL",
        risk=risk,
        posture=None if risk is None else round(100 - risk, 2),
        coverage=coverage,
        assessed_modules=len(assessed),
        applicable_modules=len(applicable),
        confirmed_critical=sum(
            result.status == Status.FAIL and result.confirmed_critical and result.confidence == "HIGH"
            for result in results
        ),
        severity=severity(risk),
        modules=scores,
    )


def score_module(
    module: Module, results: list[TestResult], measurement: tuple[str, Measurement] | None,
) -> ModuleScore:
    counts = Counter(result.status for result in results)
    valid = tuple(result for result in results if result.status in (Status.PASS, Status.FAIL))
    failures = tuple(result for result in valid if result.status == Status.FAIL)
    planned = len(results) - counts[Status.NOT_APPLICABLE]
    failure_rate = len(failures) / len(valid) if valid else None
    version = "failure-rate/1" if measurement is None else measurement[0]
    fraction = failure_rate
    if valid and measurement is not None:
        fraction = measurement[1](valid)
        if not 0 <= fraction <= 1:
            raise ValueError("A module measurement must be between 0 and 1")

    rated = failures or valid
    impact = max((result.impact for result in rated), default=None)
    exposure = max((result.exposure for result in rated), default=None)
    confidence = next(
        (level for level in ("LOW", "MEDIUM", "HIGH") if any(r.confidence == level for r in rated)), None
    )
    risk = round(100 * fraction * impact * exposure / 25, 2) if fraction is not None else None
    return ModuleScore(
        module_id=module.id, weight=module.default_weight, planned=planned, executed=len(valid),
        passed=counts[Status.PASS], failed=counts[Status.FAIL], errors=counts[Status.ERROR],
        unassessed=counts[Status.NOT_ASSESSED], not_applicable=counts[Status.NOT_APPLICABLE],
        coverage=round(len(valid) / planned, 4) if planned else None, failure_rate=failure_rate,
        measurement=fraction, measurement_version=version, impact=impact, exposure=exposure,
        confidence=confidence, risk=risk, severity=severity(risk),
    )
