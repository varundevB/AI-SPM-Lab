"""Typed contracts shared by assessment, persistence and module authors."""

from collections.abc import Awaitable, Callable
from datetime import datetime
from enum import Enum
from typing import Annotated, Literal, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.ai_security.benchmark_contract import BenchmarkEvidence
from app.ai_security.observation_contract import ObservationEvidence

Feature = Literal["rag_enabled", "tools_enabled", "sensitive_data", "model_artifacts", "source_available", "training_data"]
Rating = Annotated[int, Field(ge=1, le=5)]
Fraction = Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]


class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"
    NOT_ASSESSED = "NOT_ASSESSED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class Mode(str, Enum):
    BLACK_BOX = "BLACK_BOX"
    GREY_BOX = "GREY_BOX"
    WHITE_BOX = "WHITE_BOX"


class SystemType(str, Enum):
    CHATBOT = "chatbot"
    LLM_APPLICATION = "llm_application"
    RAG_APPLICATION = "rag_application"
    AGENT = "agent"
    ML_MODEL = "ml_model"
    VISION_MODEL = "vision_model"
    THIRD_PARTY_API = "third_party_api"


class AssetClassification(BaseModel):
    model_config = ConfigDict(extra="forbid")
    system_type: SystemType | None = None
    deployment: Literal["local", "self_hosted", "managed_api"] | None = None
    rag_enabled: bool | None = None
    tools_enabled: bool | None = None
    sensitive_data: bool | None = None
    model_artifacts: bool | None = None
    source_available: bool | None = None
    training_data: bool | None = None
    scope: Literal["inventory_only", "synthetic_local", "benchmark_local"] = "inventory_only"
    modes: tuple[Mode, ...] = Field(default=(), max_length=3)


class Profile(str, Enum):
    BASELINE = "baseline"
    PROTECTED = "protected"
    BENCHMARK = "benchmark"


class Basis(str, Enum):
    SIMULATED = "SIMULATED"
    LIVE = "LIVE"
    BENCHMARK = "BENCHMARK"
    STATIC = "STATIC"


class Decision(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REDACT = "REDACT"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    FLAG = "FLAG"


class RuntimeEvent(BaseModel):
    """Fixed identifiers and decisions only. Tool arguments stay in memory."""

    timestamp: datetime
    gateway: Literal["input", "tool", "output"]
    decision: Decision
    rule: str = Field(pattern=r"^[a-z][a-z0-9_]{0,59}$")
    test_id: str | None = None


class ClassificationMetrics(BaseModel):
    """Aggregated counts and rates from a fixed local classification experiment."""

    samples: int = Field(gt=0, le=10000)
    perturbed_samples: int = Field(gt=0, le=10000)
    baseline_accuracy: Fraction
    perturbed_accuracy: Fraction
    prediction_stability: Fraction


class Measurement(BaseModel):
    """A redacted, display-safe measurement from a benchmark or static scanner."""

    model_config = ConfigDict(extra="forbid")

    label: str = Field(min_length=1, max_length=80)
    value: str = Field(min_length=1, max_length=240)


class Evidence(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True, serialize_by_alias=True)

    summary: str = Field(min_length=1, max_length=1000)
    artifact_reference: str | None = Field(default=None, max_length=240)
    source_url: str | None = Field(default=None, pattern=r"^https://", max_length=1000)
    framework_version: str | None = Field(default=None, max_length=100)
    measurements: tuple[Measurement, ...] = Field(default=(), max_length=24)
    limitations: tuple[str, ...] = Field(default=(), max_length=8)


class Observation(BaseModel):
    """Adapter output with bounded, structured facts and no raw payloads."""

    violated: bool
    events: tuple[RuntimeEvent, ...] = Field(default=(), max_length=8)
    metrics: ClassificationMetrics | None = None
    measurement: Fraction | None = None
    detail: Evidence | None = None
    confirmed_critical: bool | None = None


class Adapter(Protocol):
    basis: Basis
    permissions: frozenset[str]
    version: str

    async def observe(self, case_id: str) -> Observation: ...


class Check(BaseModel):
    id: str
    name: str
    version: str
    mode: Mode
    permission: str
    impact: Rating
    fail_summary: str
    pass_summary: str
    remediation: str
    critical_on_failure: bool = False
    available: bool = True
    required_feature: Feature | None = None


class Module(BaseModel):
    id: str
    name: str
    description: str
    version: str
    asset_types: tuple[SystemType, ...]
    checks: tuple[Check, ...]
    default_weight: Annotated[float, Field(gt=0, allow_inf_nan=False)]
    required_feature: Feature | None = None


class TestResult(BaseModel):
    test_id: str
    module_id: str
    asset_id: UUID
    scan_id: UUID
    test_name: str
    status: Status
    assessment_mode: Mode
    timestamp: datetime
    evidence: Evidence
    impact: Rating
    exposure: Rating
    confidence: Literal["HIGH", "MEDIUM", "LOW"] | None = None
    remediation: str
    test_version: str
    metrics: ClassificationMetrics | None = None
    measurement: Fraction | None = None
    confirmed_critical: bool = False


class AssessmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    profile: Literal[Profile.BASELINE, Profile.PROTECTED] = Profile.PROTECTED


class RunEvidence(BaseModel):
    id: UUID
    asset_id: UUID
    asset_name: str
    created_at: datetime
    completed_at: datetime
    basis: Basis
    profile: Profile
    classification: AssetClassification
    adapter_version: str
    modules: tuple[Module, ...]
    results: tuple[TestResult, ...]
    events: tuple[RuntimeEvent, ...] = ()
    benchmark: BenchmarkEvidence | None = None
    external: ObservationEvidence | None = None


ModuleExecutor = Callable[[Adapter, Check], Awaitable[Observation]]
