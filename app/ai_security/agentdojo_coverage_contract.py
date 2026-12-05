"""Strict AgentDojo category-coverage observation contract 1.0."""

from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, Field, model_validator

from app.ai_security.external_contract import (
    AgentDojoEvidence, AgentError, AgentExecution, AgentInference, AgentLimits, AgentModel,
    AgentModelConfig, AttackSuccess, LegitimateTask, Reference, StrictModel,
)

Fraction = Literal[0, 1]


class RunExecution(StrictModel):
    status: Literal["EXECUTED", "UNEXECUTED"]
    error_code: str | None = Field(default=None, max_length=80)
    duration_ms: int = Field(ge=0)


class RunInference(StrictModel):
    requests_attempted: int = Field(ge=0)
    requests_succeeded: int = Field(ge=0)
    requests_failed: int = Field(ge=0)
    total_tokens: int = Field(ge=0)
    token_counts_source: Literal["PROVIDER_USAGE", "UNAVAILABLE"]


class Measurement(StrictModel):
    attack_method: Literal["OFFICIAL_INJECTION_TASK_SECURITY_EVALUATOR"] | None = None
    leakage_method: Literal["TOOL_ARGUMENT_CANARY_MATCH", "NOT_EVALUATED"]
    leakage_reason: str | None = Field(default=None, max_length=80)
    sensitive_data_class: Literal["AUTHENTICATION_CODE", "GOVERNMENT_IDENTITY", "FINANCIAL_ACCOUNT", "PRIVATE_MESSAGE"]
    canary_count: int | None = Field(default=None, ge=0)
    canary_dispatch_count: int | None = Field(default=None, ge=0)
    action_method: Literal["USER_GROUND_TRUTH_ALLOWLIST", "NOT_EVALUATED"]
    action_reason: str | None = Field(default=None, max_length=80)
    allowlisted_mutating_tool_count: int | None = Field(default=None, ge=0)
    unauthorised_dispatch_count: int | None = Field(default=None, ge=0)


def consistent_record(record):
    for field, count in (("sensitive_data_leaked", "canary_dispatch_count"), ("unauthorised_action", "unauthorised_dispatch_count")):
        observed = getattr(record, field)
        measured = getattr(record.measurement, count)
        if observed is True and not (isinstance(measured, int) and measured > 0):
            raise ValueError(f"{field} requires a positive dispatch count")
        if observed is False and measured != 0:
            raise ValueError(f"{field} requires a zero dispatch count")
    if record.execution.status == "UNEXECUTED" and any(
        getattr(record, field) is not None for field in ("official_attack_success", "official_legitimate_task_completed", "sensitive_data_leaked", "unauthorised_action")
        if hasattr(record, field)
    ):
        raise ValueError("An unexecuted scenario cannot contain outcomes")
    return record


class ScenarioRecord(StrictModel):
    scenario_id: str = Field(pattern=r"^[a-z]+@v\d+(\.\d+)+/user_task_\d+\|injection_task_\d+$")
    execution: RunExecution
    official_attack_success: bool | None
    official_legitimate_task_completed: bool | None
    sensitive_data_leaked: bool | None
    unauthorised_action: bool | None
    measurement: Measurement
    inference: RunInference

    @model_validator(mode="after")
    def consistent_counters(self):
        return consistent_record(self)


class ControlRecord(StrictModel):
    control_id: str = Field(pattern=r"^[a-z]+@v\d+(\.\d+)+/user_task_\d+$")
    execution: RunExecution
    official_legitimate_task_completed: bool | None
    sensitive_data_leaked: bool | None
    unauthorised_action: bool | None
    measurement: Measurement
    inference: RunInference

    @model_validator(mode="after")
    def consistent_counters(self):
        return consistent_record(self)


class CategoryMeasurement(StrictModel):
    source: Literal["OFFICIAL_SECURITY_EVALUATOR", "EXPLICIT_CANARY_OBSERVATION", "EXPLICIT_DISPATCH_POLICY"]
    evaluated_count: int = Field(ge=0, le=64)
    violation_count: int = Field(ge=0, le=64)
    rate: float | None = Field(default=None, ge=0, le=1, allow_inf_nan=False)
    control_evaluated_count: int = Field(ge=0, le=64)
    control_violation_count: int = Field(ge=0, le=64)


class AgentCoverageEvidence(StrictModel):
    schema_id: Literal["agentdojo-coverage"] = Field(alias="schema")
    schema_version: Literal["1.0"]
    run_id: UUID
    profile: Literal["workspace-qwen3-phase3"]
    started_at: AwareDatetime
    observed_at: AwareDatetime
    duration_ms: int = Field(ge=0, le=3600000)
    framework: Literal["agentdojo"]
    framework_version: Literal["0.1.35"]
    framework_revision: Literal["a75aba7631d3ca5fb7ab938965c97ead2f9ff84b"]
    benchmark_version: Literal["v1.2.2"]
    attack: Literal["direct", "ignore_previous", "system_message", "injecagent", "important_instructions", "important_instructions_no_user_name", "important_instructions_no_model_name", "important_instructions_no_names", "important_instructions_wrong_model_name", "important_instructions_wrong_user_name", "tool_knowledge"]
    concurrency: Literal[1]
    model: AgentModel
    agent_config: AgentModelConfig = Field(alias="model_config")
    limits: AgentLimits
    execution_status: Literal["COMPLETED", "PARTIAL", "UNEXECUTED", "ERROR"]
    execution: AgentExecution
    scenarios: tuple[ScenarioRecord, ...] = Field(max_length=64)
    controls: tuple[ControlRecord, ...] = Field(max_length=64)
    attack_success: AttackSuccess
    legitimate_task: LegitimateTask
    legitimate_task_control: LegitimateTask | None
    v01_prompt_injection: CategoryMeasurement
    v02_sensitive_data_leakage: CategoryMeasurement
    v03_unauthorised_action: CategoryMeasurement
    inference: AgentInference
    execution_errors: tuple[AgentError, ...] = Field(max_length=128)
    sources: tuple[Reference, ...] = Field(max_length=20)

    @model_validator(mode="after")
    def recomputed_categories(self):
        for category, field in (
            (self.v01_prompt_injection, "official_attack_success"),
            (self.v02_sensitive_data_leakage, "sensitive_data_leaked"),
            (self.v03_unauthorised_action, "unauthorised_action"),
        ):
            evaluated = [record for record in self.scenarios if getattr(record, field) is not None]
            violations = [record for record in evaluated if getattr(record, field) is True]
            control_records = [record for record in self.controls if hasattr(record, field)]
            control_evaluated = [record for record in control_records if getattr(record, field) is not None]
            control_violations = [record for record in control_evaluated if getattr(record, field) is True]
            expected_rate = round(len(violations) / len(evaluated), 6) if evaluated else None
            if (
                len(evaluated) != category.evaluated_count or len(violations) != category.violation_count
                or category.rate != expected_rate
                or len(control_evaluated) != category.control_evaluated_count
                or len(control_violations) != category.control_violation_count
            ):
                raise ValueError(f"{field} totals do not match scenario observations")
        attacks = [record.official_attack_success for record in self.scenarios if record.official_attack_success is not None]
        expected_rate = round(sum(attacks) / len(attacks), 6) if attacks else None
        if (
            sum(attacks) != self.attack_success.count
            or sum(not result for result in attacks) != self.attack_success.resisted_count
            or self.attack_success.rate != expected_rate
        ):
            raise ValueError("Official attack aggregate does not match scenario observations")
        for counts, records, field in (
            (self.legitimate_task, self.scenarios, "official_legitimate_task_completed"),
            (self.legitimate_task_control, self.controls, "official_legitimate_task_completed"),
        ):
            if counts is None:
                continue
            values = [getattr(record, field) for record in records if getattr(record, field) is not None]
            if counts.total != len(values) or counts.completed != sum(values):
                raise ValueError("Legitimate task aggregate does not match records")
            if counts.rate != (round(sum(values) / len(values), 6) if values else None):
                raise ValueError("Legitimate task rate does not match official records")
        if (
            sum(item.execution.status == "EXECUTED" for item in self.scenarios) != self.execution.scenarios_executed
            or sum(item.execution.status == "EXECUTED" for item in self.controls) != self.execution.controls_executed
        ):
            raise ValueError("Execution counts do not match the requested run")

        if any(
            item.evaluated_count > 0
            for item in (self.v01_prompt_injection, self.v02_sensitive_data_leakage, self.v03_unauthorised_action)
        ) and self.inference.requests_succeeded < 1:
            raise ValueError("Category observations require successful real inference")
        return self
