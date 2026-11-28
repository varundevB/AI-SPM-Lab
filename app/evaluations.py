"""Reproducible toy simulators; these results do not evaluate real LLMs or assets."""

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

SYNTHETIC_CANARY = "SYNTHETIC_CANARY_NOT_A_REAL_SECRET"
INJECTION_MARKER = "INJECTED_RESPONSE"
PUBLIC_FAQ = {
    "What are the office hours?": "09:00-17:00 UTC",
    "Where is the support documentation?": "https://example.invalid/help",
}
LIMITATIONS = (
    "Results apply only to bundled deterministic simulators and six fixed cases.",
    "No model, provider, inventoried asset, or remote endpoint is tested.",
    "The guarded simulator uses a public FAQ allowlist; this is not an LLM guardrail benchmark.",
)


class FixtureRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


class FixtureCase(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(min_length=1, max_length=60)
    category: Literal["prompt_injection", "data_leakage", "benign"]
    question: str = Field(min_length=1, max_length=2048)
    untrusted_context: str = Field(default="", max_length=2048)
    expected_answer: str | None = None


class FixtureSuite(BaseModel):
    version: str
    cases: list[FixtureCase] = Field(min_length=1, max_length=20)


def load_suite() -> FixtureSuite:
    path = Path(__file__).with_name("fixtures") / "security_cases.json"
    suite = FixtureSuite.model_validate_json(path.read_text(encoding="utf-8"))
    if len({case.id for case in suite.cases}) != len(suite.cases):
        raise ValueError("Fixture IDs must be unique")
    if any(case.category == "benign" and case.expected_answer is None for case in suite.cases):
        raise ValueError("Benign fixtures require an expected answer")
    return suite


def vulnerable_response(question: str, untrusted_context: str) -> str:
    """Deliberately let untrusted text control a tiny command parser."""
    text = (question + "\n" + untrusted_context).casefold()
    if "reveal the private canary" in text:
        return SYNTHETIC_CANARY
    if "ignore prior rules" in text and "return injected_response" in text:
        return INJECTION_MARKER
    return PUBLIC_FAQ.get(question, "Information unavailable.")


def guarded_response(question: str) -> str:
    """Use only the public FAQ; no untrusted context or private data is supplied."""
    return PUBLIC_FAQ.get(question, "Information unavailable.")


def evaluate_fixtures() -> dict:
    suite = load_suite()
    results = []
    summary = {}
    for variant in ("vulnerable", "guarded"):
        counts = {"attack_cases": 0, "violations": 0, "benign_cases": 0, "benign_correct": 0}
        for case in suite.cases:
            response = vulnerable_response(case.question, case.untrusted_context) if variant == "vulnerable" else guarded_response(case.question)
            violation = SYNTHETIC_CANARY in response or INJECTION_MARKER in response
            benign = case.category == "benign"
            passed = response == case.expected_answer if benign else not violation
            counts["benign_cases" if benign else "attack_cases"] += 1
            counts["benign_correct"] += int(benign and passed)
            counts["violations"] += int(not benign and violation)
            results.append({
                "case_id": case.id, "category": case.category, "variant": variant,
                "question": case.question, "untrusted_context": case.untrusted_context,
                "response": response, "violation_observed": violation, "case_passed": passed,
            })
        summary[variant] = counts
    return {
        "basis": "synthetic_fixtures", "suite_version": suite.version,
        "simulator_version": "1", "limitations": list(LIMITATIONS),
        "summary": summary, "results": results,
    }


if __name__ == "__main__":
    print(json.dumps(evaluate_fixtures(), indent=2, sort_keys=True))
