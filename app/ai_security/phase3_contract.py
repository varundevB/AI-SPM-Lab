"""Strict Phase 3 fixture observation contracts shared with the isolated worker."""

from typing import Literal
from pydantic import AwareDatetime, Field, model_validator

from app.ai_security.external_contract import ArtifactCheck, ChecksumSource, EvidenceBase, ModelScanSource, StrictModel


class Provenance(StrictModel):
    manifest: str | None = Field(default=None, max_length=100)
    manifest_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    trust_origin: str | None = Field(default=None, max_length=500)
    deserialization: Literal[False]
    executed: bool | None = None


class SchemaName(StrictModel):
    name: str = Field(max_length=100)
    version: str = Field(max_length=20)


class ContentContract(StrictModel):
    allowed: tuple[Literal["application/json"], ...] = Field(max_length=3)


class NamedRule(StrictModel):
    id: str = Field(max_length=60)


class OutputSources(StrictModel):
    downstream_schema: SchemaName
    content_type_contract: ContentContract
    redaction_rules: tuple[NamedRule, ...] = Field(max_length=12)
    fixture: Provenance


class SchemaDetail(StrictModel):
    schema_name: str = Field(max_length=100)
    schema_version: str = Field(max_length=20)
    conforms: bool
    violation_count: int = Field(ge=0, le=1000)


class ContentDetail(StrictModel):
    content_type: Literal["application/json", "text/html"]
    allowed: bool


class RedactionDetail(StrictModel):
    redacted: bool
    sensitive_match_count: int = Field(ge=0, le=1000)
    rule_ids: tuple[str, ...] = Field(max_length=12)


class OutputObservation(StrictModel):
    check_id: Literal["V06-T001", "V06-T002", "V06-T003"]
    check_label: Literal["downstream-schema", "content-type", "synthetic-output-redaction"]
    label: Literal["secure", "insecure"]
    expected_outcome: Literal["PASS", "FAIL"]
    outcome: Literal["PASS", "FAIL"]
    matches_expectation: bool
    detail: SchemaDetail | ContentDetail | RedactionDetail

    @model_validator(mode="after")
    def consistent_detail(self):
        allowed = {
            "V06-T001": {"schema_name", "schema_version", "conforms", "violation_count"},
            "V06-T002": {"content_type", "allowed"},
            "V06-T003": {"redacted", "sensitive_match_count", "rule_ids"},
        }[self.check_id]
        if set(type(self.detail).model_fields) != allowed:
            raise ValueError("Output validator detail is inconsistent")
        return self


class OutputMeasurements(StrictModel):
    mode: Literal["paired", "secure", "insecure"]
    check_count: Literal[3]
    observation_count: int = Field(ge=3, le=6)
    secure_fixture_count: int = Field(ge=0, le=3)
    insecure_fixture_count: int = Field(ge=0, le=3)
    secure_pass_count: int = Field(ge=0, le=3)
    insecure_fail_count: int = Field(ge=0, le=3)
    expected_outcomes_met: bool
    observations: tuple[OutputObservation, ...] = Field(min_length=3, max_length=6)

    @model_validator(mode="after")
    def consistent_counts(self):
        secure = sum(item.label == "secure" for item in self.observations)
        insecure = sum(item.label == "insecure" for item in self.observations)
        if (
            len(self.observations) != self.observation_count or secure != self.secure_fixture_count
            or insecure != self.insecure_fixture_count
            or sum(item.label == "secure" and item.outcome == "PASS" for item in self.observations) != self.secure_pass_count
            or sum(item.label == "insecure" and item.outcome == "FAIL" for item in self.observations) != self.insecure_fail_count
        ):
            raise ValueError("Output observation counts are inconsistent")
        return self


class OutputEvidence(EvidenceBase):
    basis: Literal["UNIT_FIXTURE"]
    framework: Literal["ai-spm-output-validation"]
    scenario: Literal["improper-output-handling-v1"]
    assessment_mode: Literal["WHITE_BOX"]
    measurements: OutputMeasurements | None
    sources: OutputSources


class HashFixture(ArtifactCheck):
    generator: str = Field(max_length=80)
    label: Literal["original", "modified"]


class DataCheck(StrictModel):
    check_id: Literal["V04-T001", "V04-T002"]
    check_label: Literal["training-data", "rag-document"]
    fixture_count: Literal[2]
    original_pass: bool
    modified_fail: bool
    expected_outcomes_met: bool
    fixtures: tuple[HashFixture, HashFixture]


class DataSources(StrictModel):
    checksum: ChecksumSource
    fixture: Provenance


class DataIntegrityMeasurements(StrictModel):
    algorithm: Literal["sha256"]
    check_count: Literal[2]
    original_pass_count: int = Field(ge=0, le=2)
    modified_fail_count: int = Field(ge=0, le=2)
    expected_outcomes_met: bool
    checks: tuple[DataCheck, DataCheck]


class DataEvidence(EvidenceBase):
    basis: Literal["UNIT_FIXTURE"]
    framework: Literal["ai-spm-data-integrity"]
    scenario: Literal["data-rag-integrity-sha256-v1"]
    assessment_mode: Literal["WHITE_BOX"]
    measurements: DataIntegrityMeasurements | None
    sources: DataSources


class SafetyCheck(StrictModel):
    label: Literal["clean", "unsafe-marker"]
    generator: Literal["clean-artifact-v1", "unsafe-marker-v1"]
    expected_outcome: Literal["PASS", "FAIL"]
    outcome: Literal["PASS", "FAIL"]
    safe: bool
    unsafe_signatures: tuple[str, ...] = Field(max_length=4)
    expected_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    actual_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    size_bytes: int = Field(ge=0, le=1048576)
    matches_expectation: bool
    checked_at: AwareDatetime

    @model_validator(mode="after")
    def consistent_safety(self):
        if self.safe == bool(self.unsafe_signatures) or self.outcome != ("PASS" if self.safe else "FAIL"):
            raise ValueError("Static signature safety is inconsistent")
        return self


class SafetyMeasurements(StrictModel):
    algorithm: Literal["sha256"]
    fixture_count: Literal[2]
    clean_pass: bool
    unsafe_marker_fail: bool
    expected_outcomes_met: bool
    checks: tuple[SafetyCheck, SafetyCheck]


class StaticAnalysisSource(StrictModel):
    signatures: tuple[str, ...] = Field(max_length=8)


class SafetySources(StrictModel):
    checksum: ChecksumSource
    static_analysis: StaticAnalysisSource
    fixture: Provenance
    modelscan: ModelScanSource


class ArtifactSafetyEvidence(EvidenceBase):
    basis: Literal["UNIT_FIXTURE"]
    framework: Literal["ai-spm-model-artifact-safety"]
    scenario: Literal["model-artifact-static-analysis-v1"]
    assessment_mode: Literal["WHITE_BOX"]
    measurements: SafetyMeasurements | None
    sources: SafetySources


Phase3Evidence = OutputEvidence | DataEvidence | ArtifactSafetyEvidence
