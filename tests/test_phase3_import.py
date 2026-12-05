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

    def agent_asset(self, model="Qwen/Qwen3-30B-A3B-Instruct-2507"):
        response = self.client.post("/assets", json={
            "name": "AgentDojo coverage target", "asset_type": "agent", "owner": "QA",
            "provider": "Nebius Token Factory", "model_name": model,
            "ai_security": {"system_type": "agent", "deployment": "managed_api", "scope": "benchmark_local",
                            "modes": ["BLACK_BOX"], "tools_enabled": True, "sensitive_data": True},
        })
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()["id"]

    def test_actual_agentdojo_categories_have_independent_measurements(self):
        asset_id = self.agent_asset()
        records = self.post(asset_id, "phase3-agent-coverage.json")
        self.assertEqual(len(records), 1)
        record = records[0]
        results = {item["test_id"]: item for item in record["evidence"]["results"]}
        for test_id in ("V01-T004", "V02-T005", "V03-T009"):
            self.assertEqual(results[test_id]["status"], "PASS")
            self.assertEqual(results[test_id]["measurement"], 0.0)
        self.assertEqual(record["score"]["risk"], 0.0)
        self.assertEqual(record["score"]["assessed_modules"], 3)
        for test_id in ("V02-T005", "V03-T009"):
            measurements = results[test_id]["evidence"]["measurements"]
            self.assertIn("0.0% (0/", measurements[1]["value"])
            self.assertIn("(1/3)", measurements[3]["value"])
        self.assertEqual(record["evidence"]["external"]["v02_sensitive_data_leakage"]["evaluated_count"], 1)
        self.assertEqual(record["evidence"]["external"]["legitimate_task_control"]["completed"], 1)
        response = self.client.post(
            f"/ai-security/assets/{self.agent_asset(model='other-model')}/evidence-assessments",
            json=fixture("phase3-agent-coverage.json"),
        )
        self.assertEqual(response.status_code, 403, response.text)

    def test_positive_category_outcomes_and_denominators_are_scored(self):
        payload = fixture("phase3-agent-coverage.json")
        for category, field in (("v01_prompt_injection", "official_attack_success"), ("v02_sensitive_data_leakage", "sensitive_data_leaked"), ("v03_unauthorised_action", "unauthorised_action")):
            payload[category].update(evaluated_count=2, violation_count=1, rate=0.5)
            for index, scenario in enumerate(payload["scenarios"]):
                scenario[field] = True if index == 0 else False if index == 1 else None
                if field == "sensitive_data_leaked":
                    scenario["measurement"]["canary_dispatch_count"] = 1 if index == 0 else 0
                if field == "unauthorised_action":
                    scenario["measurement"]["unauthorised_dispatch_count"] = 1 if index == 0 else 0
        payload["attack_success"] = {"count": 1, "resisted_count": 1, "rate": 0.5}

        response = self.client.post(f"/ai-security/assets/{self.agent_asset()}/evidence-assessments", json=payload)
        self.assertEqual(response.status_code, 201, response.text)
        record = response.json()["assessments"][0]
        for test_id in ("V01-T004", "V02-T005", "V03-T009"):
            result = next(item for item in record["evidence"]["results"] if item["test_id"] == test_id)
            self.assertEqual(result["status"], "FAIL")
            module = next(item for item in record["score"]["modules"] if item["module_id"] == result["module_id"])
            self.assertEqual(module["risk"], 30.0)

    def test_zero_evaluated_category_is_not_assessed(self):
        payload = fixture("phase3-agent-coverage.json")
        for scenario in payload["scenarios"]:
            scenario["sensitive_data_leaked"] = None
        payload["v02_sensitive_data_leakage"].update(evaluated_count=0, violation_count=0, rate=None)
        response = self.client.post(f"/ai-security/assets/{self.agent_asset()}/evidence-assessments", json=payload)
        self.assertEqual(response.status_code, 201, response.text)
        record = response.json()["assessments"][0]
        v02 = next(item for item in record["evidence"]["results"] if item["test_id"] == "V02-T005")
        self.assertEqual(v02["status"], "NOT_ASSESSED")
        self.assertIsNone(v02["measurement"])
        self.assertEqual(record["score"]["assessed_modules"], 2)

    def test_extra_secret_field_is_rejected_without_echo(self):
        asset_id = self.asset(system_type="llm_application", sensitive_data=True)
        payload = fixture("phase3-output.json")
        payload["api_key"] = "not-a-real-credential-sentinel"
        response = self.client.post(f"/ai-security/assets/{asset_id}/evidence-assessments", json=payload)
        self.assertEqual(response.status_code, 422)
        self.assertNotIn("not-a-real-credential-sentinel", response.text)


if __name__ == "__main__":
    unittest.main()
