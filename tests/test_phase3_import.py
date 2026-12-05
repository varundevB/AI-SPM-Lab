"""Phase 3 fixture import and compatible before/after comparison tests."""

import json
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import create_app

FIXTURES = Path(__file__).with_name("fixtures")


def fixture(name):
    return json.loads((FIXTURES / name).read_text())


class Phase3ImportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.client = self.enterContext(TestClient(create_app(Path(self.temp.name) / "db.sqlite3")))

    def asset(self, **security):
        classification = {"deployment": "local", "scope": "benchmark_local", "modes": ["WHITE_BOX", "GREY_BOX"]}
        classification.update(security)
        response = self.client.post("/assets", json={
            "name": "Phase 3 fixture", "asset_type": "model", "owner": "QA", "ai_security": classification,
        })
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()["id"]

    def post(self, asset_id, name):
        response = self.client.post(f"/ai-security/assets/{asset_id}/evidence-assessments", json=fixture(name))
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()["assessments"]

    def test_output_secure_and_insecure_results_compare(self):
        asset_id = self.asset(system_type="llm_application", sensitive_data=True)
        insecure, secure = self.post(asset_id, "phase3-output.json")
        for record, expected in ((insecure, "FAIL"), (secure, "PASS")):
            results = [item for item in record["evidence"]["results"] if item["test_id"].startswith("V06")]
            self.assertEqual(len(results), 3)
            self.assertTrue(all(item["status"] == expected for item in results))
            self.assertTrue(all(item["evidence"]["limitations"] for item in results))
            self.assertEqual(record["evidence"]["basis"], "STATIC")
        self.assertEqual(insecure["evidence"]["profile"], "baseline")
        self.assertEqual(secure["evidence"]["profile"], "protected")
        self.assertEqual(insecure["score"]["risk"], 48.0)
        self.assertEqual(secure["score"]["risk"], 0.0)
        response = self.client.get(
            f"/ai-security/assessments/{secure['evidence']['id']}/comparison",
            params={"baseline_id": insecure["evidence"]["id"]},
        )
        self.assertEqual(response.status_code, 200, response.text)
        comparison = response.json()
        self.assertTrue(comparison["matched_coverage"])
        self.assertEqual(comparison["risk_delta"], -48.0)
        self.assertEqual(len(comparison["changes"]), 3)
        for item in secure["evidence"]["results"]:
            if item["test_id"] == "V06-T003":
                detail = item["evidence"]["measurements"]
                self.assertFalse(any("CANARY-" in measurement["value"] for measurement in detail))

    def test_data_original_and_modified_are_distinct_checks(self):
        asset_id = self.asset(system_type="rag_application", training_data=True, rag_enabled=True)
        modified, original = self.post(asset_id, "phase3-data.json")
        for record, expected in ((modified, "FAIL"), (original, "PASS")):
            results = [item for item in record["evidence"]["results"] if item["test_id"] in ("V04-T001", "V04-T002")]
            self.assertEqual([item["status"] for item in results], [expected, expected])
            self.assertTrue(all(item["measurement"] == (1.0 if expected == "FAIL" else 0.0) for item in results))
        unsupported = next(item for item in original["evidence"]["results"] if item["test_id"] == "V04-T003")
        self.assertEqual(unsupported["status"], "NOT_ASSESSED")

    def test_static_serialization_has_separate_check_and_unsupported_remains(self):
        asset_id = self.asset(system_type="ml_model", model_artifacts=True)
        unsafe, clean = self.post(asset_id, "phase3-safety.json")
        unsafe_result = next(item for item in unsafe["evidence"]["results"] if item["test_id"] == "V08-T004")
        clean_result = next(item for item in clean["evidence"]["results"] if item["test_id"] == "V08-T004")
        self.assertEqual(unsafe_result["status"], "FAIL")
        self.assertEqual(clean_result["status"], "PASS")
        self.assertEqual(unsafe["score"]["risk"], 48.0)
        self.assertEqual(clean["score"]["risk"], 0.0)
        self.assertEqual(unsafe_result["evidence"]["measurements"][1]["label"], "Observed SHA-256")
        self.assertIn("no artifact deserialised or scanned", unsafe_result["evidence"]["measurements"][2]["value"])
        unsupported = next(item for item in unsafe["evidence"]["results"] if item["test_id"] == "V08-T003")
        self.assertEqual(unsupported["status"], "NOT_ASSESSED")

    def test_fixture_error_is_not_a_clean_check(self):
        asset_id = self.asset(system_type="llm_application", sensitive_data=True)
        payload = fixture("phase3-output.json")
        payload.update(execution_status="ERROR", measurements=None,
                       error={"code": "MANIFEST_UNREADABLE", "message": "Safe error identifier"})
        response = self.client.post(f"/ai-security/assets/{asset_id}/evidence-assessments", json=payload)
        self.assertEqual(response.status_code, 201, response.text)
        records = response.json()["assessments"]
        self.assertEqual(len(records), 1)
        results = [item for item in records[0]["evidence"]["results"] if item["test_id"].startswith("V06")]
        self.assertTrue(all(item["status"] == "ERROR" for item in results))
        self.assertIsNone(records[0]["score"]["risk"])

    def test_extra_secret_field_is_rejected_without_echo(self):
        asset_id = self.asset(system_type="llm_application", sensitive_data=True)
        payload = fixture("phase3-output.json")
        payload["api_key"] = "not-a-real-credential-sentinel"
        response = self.client.post(f"/ai-security/assets/{asset_id}/evidence-assessments", json=payload)
        self.assertEqual(response.status_code, 422)
        self.assertNotIn("not-a-real-credential-sentinel", response.text)


if __name__ == "__main__":
    unittest.main()
