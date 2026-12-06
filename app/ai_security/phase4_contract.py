"""Bounded score-free Phase 4 observations."""

from typing import Literal

from pydantic import Field, field_validator

from app.ai_security.external_contract import EvidenceBase, StrictModel


class Phase4Check(StrictModel):
    test_id: Literal["V04-T005", "V07-T003", "V08-T004"]
    label: Literal["original-control", "modified", "original", "baseline", "adversarial"]
    expected_outcome: Literal["PASS", "FAIL"]
    observed_outcome: Literal["PASS", "FAIL"]
    measurements: dict[str, int | float | str | bool] = Field(max_length=32)

    @field_validator("measurements")
    @classmethod
    def safe_measurements(cls, value):
        for key, item in value.items():
            if not key or len(key) > 80 or (isinstance(item, str) and len(item) > 120):
                raise ValueError("Measurement identifiers and strings must be bounded")
            if isinstance(item, float) and not (-1e100 < item < 1e100):
                raise ValueError("Measurements must be finite")
        return value


class Phase4Measurements(StrictModel):
    checks: tuple[Phase4Check, ...] = Field(min_length=1, max_length=4)


class Phase4Sources(StrictModel):
    documentation: str = Field(pattern=r"^https://", max_length=1000)
    references: tuple[str, ...] = Field(max_length=12)


class Phase4Evidence(EvidenceBase):
    schema_id: Literal["phase4-observation"] = Field(alias="schema")
    basis: Literal["UNIT_FIXTURE", "BENCHMARK"]
    framework: Literal["hmac-sha256", "art-zoo", "pickletools-static"]
    scenario: str = Field(min_length=1, max_length=100)
    limits: tuple[str, ...] = Field(alias="limitations", max_length=16)
    assessment_mode: Literal["WHITE_BOX", "BLACK_BOX"]
    measurements: Phase4Measurements | None
    sources: Phase4Sources

    @field_validator("sources")
    @classmethod
    def safe_sources(cls, value):
        if any(not item.startswith("https://") or len(item) > 1000 for item in value.references):
            raise ValueError("Sources must use bounded HTTPS URLs")
        return value
