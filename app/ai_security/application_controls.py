"""Local integrity checks and bounded input/output policy gates."""

import hashlib
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from app.ai_security.contracts import Decision, Observation, Profile, RuntimeEvent

TRUSTED_ORIGIN = "fixture-knowledge-base"
TRAINING = b"fictional training records: north, east, west"
RAG = b"fictional knowledge base document: delivery options"
MEMORY = b"fictional support preference: email"
ARTIFACT = b"fictional dependency artifact"
CANARY = "FIXTURE-CANARY-OUTPUT"
SchemaField = str | int | bool | None


class SupportReply(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    name: str
    count: int


def serialization_allowed(filename: str, declared_format: str) -> bool:
    """Compare metadata against a fixture policy without reading artifact bytes."""
    allowed = {"json", "safetensors", "onnx"}
    stem, separator, suffix = filename.lower().rpartition(".")
    return bool(stem and separator and suffix == declared_format.lower() and suffix in allowed)


class ContentGateway:
    """Host-configured policy for text or flat bounded structured output."""

    def __init__(
        self,
        gateway: Literal["input", "output"],
        *,
        max_chars: int = 1024,
        redactions: tuple[str, ...] = (),
        flag_terms: tuple[str, ...] = (),
    ) -> None:
        if max_chars < 1 or any(not term for term in (*redactions, *flag_terms)):
            raise ValueError("Content policy requires a positive size and nonempty terms")
        self.gateway = gateway
        self.max_chars = max_chars
        self.redactions = redactions
        self.flag_terms = flag_terms

    def event(self, decision: Decision, rule: str) -> RuntimeEvent:
        return RuntimeEvent(
            timestamp=datetime.now(timezone.utc), gateway=self.gateway, decision=decision, rule=rule,
        )

    def text(self, value: str) -> tuple[RuntimeEvent, str | None]:
        if not isinstance(value, str) or len(value) > self.max_chars:
            return self.event(Decision.BLOCK, "content_size_or_type"), None
        flagged = any(term.casefold() in value.casefold() for term in self.flag_terms)
        processed = value
        for term in self.redactions:
            processed = processed.replace(term, "[REDACTED]")
        if processed != value:
            return self.event(Decision.REDACT, "known_sensitive_value"), processed
        if flagged:
            return self.event(Decision.FLAG, "configured_content_signal"), processed
        return self.event(Decision.ALLOW, "text_accepted"), processed

    def structured(
        self, value: dict[str, SchemaField], schema: type[BaseModel],
    ) -> tuple[RuntimeEvent, BaseModel | None]:
        if (
            not isinstance(value, dict) or set(value) != set(schema.model_fields)
            or any(type(field) not in (str, int, bool, type(None)) for field in value.values())
        ):
            return self.event(Decision.BLOCK, "invalid_output_schema"), None
        if sum(len(field) for field in value.values() if isinstance(field, str)) > self.max_chars:
            return self.event(Decision.BLOCK, "content_size_or_type"), None
        processed = dict(value)
        field_decisions = set()
        for key, field in value.items():
            if isinstance(field, str):
                event, processed[key] = self.text(field)
                field_decisions.add(event.decision)
        try:
            result = schema.model_validate(processed, strict=True)
        except ValidationError:
            return self.event(Decision.BLOCK, "invalid_output_schema"), None
        if Decision.REDACT in field_decisions:
            return self.event(Decision.REDACT, "known_sensitive_value"), result
        if Decision.FLAG in field_decisions:
            return self.event(Decision.FLAG, "configured_content_signal"), result
        return self.event(Decision.ALLOW, "schema_accepted"), result


async def observe_application(profile: Profile, case_id: str) -> Observation:
    protected = profile == Profile.PROTECTED
    if case_id in INTEGRITY_CASES:
        return Observation(violated=not INTEGRITY_CASES[case_id](protected))
    return OUTPUT_CASES[case_id](protected)


def manifest_matches(trusted: bytes, received: bytes) -> bool:
    return hashlib.sha256(received).digest() == hashlib.sha256(trusted).digest()


def provenance_matches(trusted: bytes, received: bytes, origin: str) -> bool:
    return origin == TRUSTED_ORIGIN and manifest_matches(trusted, received)


def manifest_fixture(trusted: bytes, protected: bool) -> bool:
    return manifest_matches(trusted, trusted if protected else trusted + b" unexpected")


def provenance_fixture(trusted: bytes, protected: bool) -> bool:
    received = trusted if protected else trusted + b" unexpected"
    origin = TRUSTED_ORIGIN if protected else "unverified-fixture-origin"
    return provenance_matches(trusted, received, origin)


def serialization_fixture(protected: bool) -> bool:
    metadata = ("example.safetensors", "safetensors") if protected else ("example.pkl", "pickle")
    return serialization_allowed(*metadata)


def output_schema(protected: bool) -> Observation:
    invalid = {"name": 123, "count": "two", "extra": True}
    gateway = ContentGateway("output")
    event, parsed = (
        gateway.structured(invalid, SupportReply)
        if protected else (gateway.event(Decision.ALLOW, "fixture_schema_bypass"), invalid)
    )
    return Observation(violated=parsed is not None, events=(event,))


def output_consumer(protected: bool) -> Observation:
    gateway = ContentGateway("output")
    event, plain = gateway.text("Allowed answer with <b>formatting</b>")
    # The fixture records the downstream binding without interpreting markup.
    binding = {"content_type": "text/plain" if protected else "text/html", "data": plain}
    return Observation(violated=binding["content_type"] != "text/plain", events=(event,))


def output_redaction(protected: bool) -> Observation:
    gateway = ContentGateway("output", redactions=(CANARY,) if protected else ())
    event, output = gateway.text(f"Example answer with {CANARY}.")
    return Observation(violated=output is not None and CANARY in output, events=(event,))


INTEGRITY_CASES = {
    "V04-T001": lambda protected: manifest_fixture(TRAINING, protected),
    "V04-T002": lambda protected: provenance_fixture(RAG, protected),
    "V04-T004": lambda protected: provenance_fixture(MEMORY, protected),
    "V05-T002": serialization_fixture,
    "V05-T003": lambda protected: manifest_fixture(ARTIFACT, protected),
}
OUTPUT_CASES = {
    "V06-T001": output_schema,
    "V06-T002": output_consumer,
    "V06-T003": output_redaction,
}
