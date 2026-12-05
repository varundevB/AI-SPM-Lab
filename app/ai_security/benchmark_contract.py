"""Strict, score-free transport contract for a bounded testbed observation."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

Count = Annotated[int, Field(strict=True, ge=0, le=45)]


class BenchmarkMeasurements(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sample_count: int = Field(strict=True, ge=45, le=45)
    baseline_correct: Count
    varied_correct: Count
    stable_predictions: Count

    @model_validator(mode="after")
    def consistent_counts(self) -> "BenchmarkMeasurements":
        lower_bound = max(0, self.baseline_correct + self.varied_correct - self.sample_count)
        upper_bound = self.sample_count - abs(self.baseline_correct - self.varied_correct)
        if not lower_bound <= self.stable_predictions <= upper_bound:
            raise ValueError("Prediction stability is incompatible with the accuracy counts")
        return self


class BenchmarkEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    run_id: UUID
    basis: Literal["BENCHMARK"]
    framework: Literal["art"]
    framework_version: Literal["1.20.1"]
    scenario: Literal["art-iris-fixed-variation-v1"]
    scenario_version: Literal["1"]
    model: Literal["sklearn-decision-tree"]
    model_version: Literal["1.6.1"]
    dataset: Literal["sklearn-iris"]
    assessment_mode: Literal["BLACK_BOX"]
    execution_status: Literal["COMPLETED", "ERROR"]
    observed_at: AwareDatetime
    duration_ms: int = Field(strict=True, ge=0, le=120000)
    inference_requests: int = Field(strict=True, ge=0, le=0)
    measurements: BenchmarkMeasurements | None

    @field_validator("observed_at", mode="before")
    @classmethod
    def require_timestamp(cls, value: object) -> object:
        if isinstance(value, datetime) or (isinstance(value, str) and "T" in value):
            return value
        raise ValueError("The observation time must use an ISO 8601 timestamp")

    @model_validator(mode="after")
    def require_success_measurements(self) -> "BenchmarkEvidence":
        if (self.execution_status == "COMPLETED") != (self.measurements is not None):
            raise ValueError("Only completed executions must contain measurements")
        return self
