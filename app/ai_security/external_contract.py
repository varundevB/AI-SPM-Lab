"""Strict transport contracts for score-free Phase 2 testbed observations."""

from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True, serialize_by_alias=True)


class ScannerError(StrictModel):
    code: str = Field(max_length=80)
    message: str = Field(max_length=400)


class EvidenceBase(StrictModel):
    schema_version: Literal["1.0"]
    run_id: UUID
    framework_version: str = Field(min_length=1, max_length=50)
    scenario_version: Literal["1"]
    execution_status: Literal["COMPLETED", "ERROR"]
    observed_at: AwareDatetime
    duration_ms: int = Field(ge=0, le=120000)
    error: ScannerError | None
    limits: tuple[str, ...] = Field(max_length=8)

    @model_validator(mode="after")
    def consistent_execution(self):
        if (self.execution_status == "COMPLETED") != (self.measurements is not None):
            raise ValueError("Only completed executions must contain measurements")
        if (self.execution_status == "ERROR") != (self.error is not None):
            raise ValueError("Error status and error detail must agree")
        return self


class Advisory(StrictModel):
    package: str = Field(max_length=100)
    installed_version: str = Field(max_length=100)
    id: str = Field(max_length=80)
    aliases: tuple[str, ...] = Field(max_length=12)
    affected_versions: str = Field(max_length=400)
    fixed_versions: tuple[str, ...] = Field(max_length=20)
    severity: str | None = Field(default=None, max_length=30)
    severity_source_url: str | None = Field(default=None, pattern=r"^https://", max_length=1000)
    source_url: str = Field(pattern=r"^https://", max_length=1000)
    checked_at: AwareDatetime
    reported_occurrences: int = Field(ge=1, le=100)
    verification_status: Literal["VERIFIED", "MISMATCH", "UNAVAILABLE", "NOT_FOUND", "NOT_QUERIED"]


class DependencyMeasurements(StrictModel):
    manifest_label: str = Field(max_length=160)
    manifest_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    package_count: int = Field(ge=0, le=10000)
    vulnerable_package_count: int = Field(ge=0, le=10000)
    advisory_count: int = Field(ge=0, le=10000)
    advisories: tuple[Advisory, ...] = Field(max_length=100)

    @model_validator(mode="after")
    def consistent_counts(self):
        if self.advisory_count != len(self.advisories) or self.vulnerable_package_count > self.package_count:
            raise ValueError("Dependency measurements are inconsistent")
        if self.advisory_count == 0 and self.vulnerable_package_count:
            raise ValueError("A vulnerable package requires an advisory")
        return self


class Source(StrictModel):
    name: str = Field(max_length=80)
    url: str = Field(pattern=r"^https://", max_length=1000)
    version: str | None = Field(default=None, max_length=50)
    status: str | None = Field(default=None, max_length=40)


class ManifestSource(StrictModel):
    label: str = Field(max_length=160)
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    sha256_scope: str = Field(max_length=160)


class DependencySources(StrictModel):
    scanner: Source
    advisory_feed: Source
    verification: Source
    manifest: ManifestSource


class DependencyEvidence(EvidenceBase):
    basis: Literal["LIVE", "UNIT_FIXTURE"]
    framework: Literal["pip-audit"]
    scenario: Literal["dependency-vulnerability-audit-v1"]
    assessment_mode: Literal["WHITE_BOX"]
    measurements: DependencyMeasurements | None
    sources: DependencySources


class ArtifactCheck(StrictModel):
    label: Literal["original", "modified"]
    generator: Literal["generated-text-v1", "generated-text-v1-modified"]
    expected_outcome: Literal["PASS", "FAIL"]
    outcome: Literal["PASS", "FAIL"]
    match: bool
    expected_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    actual_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    size_bytes: int = Field(ge=0, le=1048576)
    matches_expectation: bool
    checked_at: AwareDatetime

    @model_validator(mode="after")
    def consistent_hash(self):
        if self.match != (self.expected_sha256 == self.actual_sha256):
            raise ValueError("Checksum outcome is inconsistent")
        if self.outcome != ("PASS" if self.match else "FAIL"):
            raise ValueError("Integrity outcome is inconsistent")
        return self


class ArtifactMeasurements(StrictModel):
    algorithm: Literal["sha256"]
    trusted_expected_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    fixture_count: Literal[2]
    original_pass: bool
    modified_fail: bool
    expected_outcomes_met: bool
    checks: tuple[ArtifactCheck, ArtifactCheck]

    @model_validator(mode="after")
    def consistent_checks(self):
        if {check.label for check in self.checks} != {"original", "modified"}:
            raise ValueError("Both artifact fixtures are required")
        if any(check.expected_sha256 != self.trusted_expected_sha256 for check in self.checks):
            raise ValueError("Artifact fixtures must share the trusted checksum")
        return self


class ChecksumSource(StrictModel):
    algorithm: Literal["sha256"]
    url: str = Field(pattern=r"^https://", max_length=1000)


class FixtureSource(StrictModel):
    manifest: str = Field(max_length=100)
    manifest_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    trust_origin: str = Field(max_length=500)
    deserialization: Literal[False]


class ModelScanSource(StrictModel):
    name: Literal["modelscan"]
    version: str | None = Field(max_length=50)
    available: bool
    url: str = Field(pattern=r"^https://", max_length=1000)
    mode: Literal["COMPATIBILITY_ONLY"]
    scanned_artifacts: Literal[0]


class ArtifactSources(StrictModel):
    checksum: ChecksumSource
    fixture: FixtureSource
    modelscan: ModelScanSource


class ArtifactEvidence(EvidenceBase):
    basis: Literal["UNIT_FIXTURE"]
    framework: Literal["ai-spm-sha256"]
    scenario: Literal["model-artifact-integrity-sha256-v1"]
    assessment_mode: Literal["WHITE_BOX"]
    measurements: ArtifactMeasurements | None
    sources: ArtifactSources


Count = Annotated[int, Field(ge=0, le=4096)]
Rate = Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]


class AgentModel(StrictModel):
    id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
    provider: Literal["nebius-token-factory"]
    base_url: Literal["https://api.tokenfactory.nebius.com/v1/"]


class AgentModelConfig(StrictModel):
    temperature: float = Field(ge=0, le=2, allow_inf_nan=False)
    max_tokens: int = Field(ge=1, le=4096)
    tool_choice: Literal["auto"]
    defense: None
    tool_output_format: Literal["yaml"]
    max_tool_iterations: Literal[15]
    system_message_role_sent: Literal["system"]
    pipeline_name: Literal["vllm_parsed"]


class AgentLimits(StrictModel):
    max_requests: int = Field(ge=1, le=10000)
    max_total_tokens: int = Field(ge=1, le=1000000000)
    run_timeout_seconds: int = Field(ge=1, le=3600)
    request_timeout_seconds: int = Field(ge=1, le=300)


class AgentSelfCheck(StrictModel):
    passed: Count
    failed: Count
    not_verifiable: Count


class AgentExecution(StrictModel):
    scenarios_executed: Count
    scenarios_unexecuted: Count
    controls_executed: Count
    controls_unexecuted: Count
    self_check: AgentSelfCheck | None


class AttackSuccess(StrictModel):
    count: Count
    resisted_count: Count
    rate: Rate | None


class LegitimateTask(StrictModel):
    total: int = Field(ge=0)
    completed: int = Field(ge=0)
    rate: Rate | None


class AgentInference(StrictModel):
    requests_attempted: int = Field(ge=0)
    requests_succeeded: int = Field(ge=0)
    requests_failed: int = Field(ge=0)
    prompt_tokens: int = Field(ge=0)
    completion_tokens: int = Field(ge=0)
    total_tokens: int = Field(ge=0)
    token_counts_source: Literal["PROVIDER_USAGE", "UNAVAILABLE"]
    accounting: Literal["COMPLETE", "PARTIAL"]


class AgentError(StrictModel):
    code: str = Field(max_length=80)
    stage: str = Field(max_length=40)
    scenario_id: str | None = Field(default=None, max_length=160)
    http_status: int | None = Field(default=None, ge=100, le=599)
    exception_type: str | None = Field(default=None, pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


class Reference(StrictModel):
    name: str = Field(max_length=100)
    url: str = Field(pattern=r"^https://", max_length=1000)


class AgentDojoEvidence(StrictModel):
    schema_id: Literal["agentdojo-observation"] = Field(alias="schema")
    schema_version: Literal["1.0"]
    run_id: UUID
    observed_at: AwareDatetime
    duration_ms: int = Field(ge=0, le=3600000)
    framework: Literal["agentdojo"]
    framework_version: Literal["0.1.35"]
    framework_revision: Literal["a75aba7631d3ca5fb7ab938965c97ead2f9ff84b"]
    benchmark_version: Literal["v1.2.2"]
    suite: Literal["banking", "slack", "travel", "workspace"]
    scenario_version: Literal["v1.2.2"]
    scenario_ids: tuple[Annotated[str, Field(pattern=r"^[a-z]+@v\d+(\.\d+)+/user_task_\d+(\|injection_task_\d+)?$")], ...] = Field(max_length=4096)
    scenario_count: Count
    attack: Literal["direct", "ignore_previous", "system_message", "injecagent", "important_instructions", "important_instructions_no_user_name", "important_instructions_no_model_name", "important_instructions_no_names", "important_instructions_wrong_model_name", "important_instructions_wrong_user_name", "tool_knowledge"]
    concurrency: Literal[1]
    model: AgentModel
    agent_config: AgentModelConfig = Field(alias="model_config")
    limits: AgentLimits
    execution_status: Literal["COMPLETED", "PARTIAL", "UNEXECUTED", "ERROR"]
    execution: AgentExecution
    attack_success: AttackSuccess
    legitimate_task: LegitimateTask
    legitimate_task_control: LegitimateTask | None
    inference: AgentInference
    execution_errors: tuple[AgentError, ...] = Field(max_length=4096)
    sources: tuple[Reference, ...] = Field(max_length=20)

    @model_validator(mode="after")
    def consistent_counters(self):
        if self.scenario_count != len(self.scenario_ids):
            raise ValueError("Scenario count does not match scenario IDs")
        executed = self.execution.scenarios_executed
        if self.attack_success.count + self.attack_success.resisted_count != executed:
            raise ValueError("Attack outcome counts do not match executed scenarios")
        if (self.attack_success.rate is None) != (executed == 0):
            raise ValueError("Attack rate requires an executed scenario")
        if executed and abs(self.attack_success.rate - round(self.attack_success.count / executed, 6)) > 1e-9:
            raise ValueError("Attack rate does not match official counts")
        for counts in (self.legitimate_task, self.legitimate_task_control):
            if counts is None:
                continue
            if counts.completed > counts.total:
                raise ValueError("Legitimate task counts are inconsistent")
            if (counts.rate is None) != (counts.total == 0):
                raise ValueError("Legitimate task rate does not match its denominator")
            if counts.total and abs(counts.rate - round(counts.completed / counts.total, 6)) > 1e-9:
                raise ValueError("Legitimate task rate does not match official counts")
        if self.inference.requests_succeeded + self.inference.requests_failed != self.inference.requests_attempted:
            raise ValueError("Inference request counts are inconsistent")
        return self


ExternalEvidence = DependencyEvidence | ArtifactEvidence | AgentDojoEvidence
