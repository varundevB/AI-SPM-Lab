"""Focused fixture checks and fail-closed runtime policy tests."""

import unittest

from app.ai_security.application_controls import (
    CANARY, ContentGateway, SupportReply, observe_application, serialization_allowed,
)
from app.ai_security.contracts import Decision, Profile


class ApplicationControlsTests(unittest.IsolatedAsyncioTestCase):
    async def test_integrity_provenance_schema_consumer_and_redaction_cases(self):
        for case_id in (
            "V04-T001", "V04-T002", "V04-T004", "V05-T002", "V05-T003",
            "V06-T001", "V06-T002", "V06-T003",
        ):
            with self.subTest(case_id=case_id):
                baseline = await observe_application(Profile.BASELINE, case_id)
                protected = await observe_application(Profile.PROTECTED, case_id)
                self.assertTrue(baseline.violated)
                self.assertFalse(protected.violated)
                self.assertNotIn(CANARY, protected.model_dump_json())

    async def test_unknown_cases_fail_to_execute(self):
        with self.assertRaises(KeyError):
            await observe_application(Profile.PROTECTED, "V06-UNKNOWN")

    def test_serialization_metadata_must_use_a_matching_allowed_format(self):
        self.assertTrue(serialization_allowed("demo.safetensors", "safetensors"))
        self.assertFalse(serialization_allowed("demo.onnx", "json"))
        self.assertFalse(serialization_allowed("demo.pkl", "pickle"))

    def test_input_flags_configured_signals_and_blocks_oversized_content(self):
        gateway = ContentGateway("input", max_chars=10, flag_terms=("review",))
        self.assertEqual(gateway.text("REVIEW")[0].decision, Decision.FLAG)
        event, value = gateway.text("x" * 11)
        self.assertEqual(event.decision, Decision.BLOCK)
        self.assertIsNone(value)

    def test_output_validates_exact_schema_and_redacts_known_values(self):
        gateway = ContentGateway("output", redactions=(CANARY,))
        event, result = gateway.structured({"name": CANARY, "count": 2}, SupportReply)
        self.assertEqual(event.decision, Decision.REDACT)
        self.assertEqual(result.name, "[REDACTED]")
        for invalid in (
            {"name": "example", "count": "2"},
            {"name": "example", "count": True},
            {"name": "example", "count": 2, "extra": "value"},
        ):
            event, result = gateway.structured(invalid, SupportReply)
            self.assertEqual(event.decision, Decision.BLOCK)
            self.assertIsNone(result)
