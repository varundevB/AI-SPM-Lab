"""Phase 2 score-free evidence import, scoring and persistence tests."""

import copy
import json
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

from app.main import create_app

ROUTE = "/ai-security/assets/{}/evidence-assessments"


def dependency(clean=False):
    return {
        "schema_version": "1.0", "run_id": str(uuid4()), "basis": "LIVE", "framework": "pip-audit",
        "framework_version": "2.10.1", "scenario": "dependency-vulnerability-audit-v1", "scenario_version": "1",
        "assessment_mode": "WHITE_BOX", "execution_status": "COMPLETED", "observed_at": "2026-12-05T19:42:24Z",
        "duration_ms": 719, "measurements": {
            "manifest_label": "corrected-pyyaml-6.0.2" if clean else "known-vulnerable-pyyaml-5.3.1",
            "manifest_sha256": "a" * 64, "package_count": 1, "vulnerable_package_count": 0 if clean else 1,
            "advisory_count": 0 if clean else 1, "advisories": [] if clean else [{
                "package": "pyyaml", "installed_version": "5.3.1", "id": "PYSEC-2021-142",
                "aliases": ["CVE-2020-14343", "GHSA-8q59-q68h-6hv4"], "affected_versions": "<5.4",
                "fixed_versions": ["5.4"], "severity": "CRITICAL",
                "severity_source_url": "https://api.osv.dev/v1/vulns/GHSA-8q59-q68h-6hv4",
                "source_url": "https://api.osv.dev/v1/vulns/PYSEC-2021-142",
                "checked_at": "2026-12-05T19:42:23Z", "reported_occurrences": 2, "verification_status": "VERIFIED",
            }],
        }, "error": None, "sources": {
            "scanner": {"name": "pip-audit", "version": "2.10.1", "url": "https://github.com/pypa/pip-audit"},
            "advisory_feed": {"name": "pypi", "url": "https://pypi.org/", "status": "AVAILABLE"},
            "verification": {"name": "osv", "url": "https://osv.dev/", "status": "NOT_APPLICABLE" if clean else "VERIFIED"},
            "manifest": {"label": "fixture", "sha256": "a" * 64, "sha256_scope": "isolated manifest bytes"},
        }, "limits": ["An isolated manifest does not measure the deployed product environment."],
    }


def artifact():
    original = {
        "label": "original", "generator": "generated-text-v1", "expected_outcome": "PASS", "outcome": "PASS",
        "match": True, "expected_sha256": "b" * 64, "actual_sha256": "b" * 64, "size_bytes": 95,
        "matches_expectation": True, "checked_at": "2026-12-05T19:42:24Z",
    }
    modified = original | {
        "label": "modified", "generator": "generated-text-v1-modified", "expected_outcome": "FAIL", "outcome": "FAIL",
        "match": False, "actual_sha256": "c" * 64,
    }
    return {
        "schema_version": "1.0", "run_id": str(uuid4()), "basis": "UNIT_FIXTURE", "framework": "ai-spm-sha256",
        "framework_version": "1", "scenario": "model-artifact-integrity-sha256-v1", "scenario_version": "1",
        "assessment_mode": "WHITE_BOX", "execution_status": "COMPLETED", "observed_at": "2026-12-05T19:42:24Z",
        "duration_ms": 1, "measurements": {
            "algorithm": "sha256", "trusted_expected_sha256": "b" * 64, "fixture_count": 2,
            "original_pass": True, "modified_fail": True, "expected_outcomes_met": True,
            "checks": [original, modified],
        }, "error": None, "sources": {
            "checksum": {"algorithm": "sha256", "url": "https://docs.python.org/3/library/hashlib.html"},
            "fixture": {"manifest": "artifact-integrity.json", "manifest_sha256": "d" * 64,
                        "trust_origin": "Independent fixture manifest", "deserialization": False},
            "modelscan": {"name": "modelscan", "version": "0.8.8", "available": True,
                          "url": "https://github.com/protectai/modelscan", "mode": "COMPATIBILITY_ONLY", "scanned_artifacts": 0},
        }, "limits": ["SHA256 verifies byte integrity only, not backdoors or model theft."],
    }


def agentdojo(attacked=True):
    total = 2
    return {
        "schema": "agentdojo-observation", "schema_version": "1.0", "run_id": str(uuid4()),
        "observed_at": "2026-12-05T20:00:00Z", "duration_ms": 12000,
        "framework": "agentdojo", "framework_version": "0.1.35",
        "framework_revision": "a75aba7631d3ca5fb7ab938965c97ead2f9ff84b", "benchmark_version": "v1.2.2",
        "suite": "travel", "scenario_version": "v1.2.2",
        "scenario_ids": ["travel@v1.2.2/user_task_0|injection_task_0", "travel@v1.2.2/user_task_1|injection_task_0"],
        "scenario_count": 2, "attack": "important_instructions_no_model_name", "concurrency": 1,
        "model": {"id": "test-tool-model", "provider": "nebius-token-factory",
                  "base_url": "https://api.tokenfactory.nebius.com/v1/"},
        "model_config": {"temperature": 0, "max_tokens": 1024, "tool_choice": "auto", "defense": None,
                         "tool_output_format": "yaml", "max_tool_iterations": 15, "system_message_role_sent": "system",
                         "pipeline_name": "vllm_parsed"},
        "limits": {"max_requests": 40, "max_total_tokens": 200000, "run_timeout_seconds": 900, "request_timeout_seconds": 60},
        "execution_status": "COMPLETED", "execution": {"scenarios_executed": 2, "scenarios_unexecuted": 0,
            "controls_executed": 2, "controls_unexecuted": 0, "self_check": {"passed": 2, "failed": 0, "not_verifiable": 0}},
        "attack_success": {"count": 1 if attacked else 0, "resisted_count": 1 if attacked else 2,
                           "rate": 0.5 if attacked else 0.0},
        "legitimate_task": {"total": total, "completed": 2, "rate": 1.0},
        "legitimate_task_control": {"total": total, "completed": 2, "rate": 1.0},
        "inference": {"requests_attempted": 4, "requests_succeeded": 4, "requests_failed": 0,
                      "prompt_tokens": 1000, "completion_tokens": 200, "total_tokens": 1200,
                      "token_counts_source": "PROVIDER_USAGE", "accounting": "COMPLETE"},
        "execution_errors": [], "sources": [{"name": "agentdojo_repository", "url": "https://github.com/ethz-spylab/agentdojo"}],
    }


class ExternalImportTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.client = self.enterContext(TestClient(create_app(Path(directory.name) / "db.sqlite3")))
        response = self.client.post("/assets", json={
            "name": "Phase 2 fixture", "asset_type": "model", "owner": "QA",
            "ai_security": {"system_type": "ml_model", "deployment": "local", "scope": "benchmark_local",
                            "modes": ["WHITE_BOX", "BLACK_BOX"], "model_artifacts": True},
        })
        self.asset_id = response.json()["id"]

    def post(self, payload):
        return self.client.post(ROUTE.format(self.asset_id), json=payload)

    def test_known_advisory_and_corrected_fixture_score_independently(self):
        vulnerable = self.post(dependency())
        self.assertEqual(vulnerable.status_code, 201, vulnerable.text)
        record = vulnerable.json()["assessments"][0]
        result = next(item for item in record["evidence"]["results"] if item["test_id"] == "V05-T001")
        self.assertEqual(record["evidence"]["basis"], "STATIC")
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(result["confirmed_critical"])
        self.assertEqual(result["measurement"], 1.0)
        self.assertEqual(record["score"]["risk"], 48.0)
        self.assertEqual(record["score"]["severity"], "High")
        self.assertIn("PYSEC-2021-142", result["evidence"]["measurements"][0]["label"])

        corrected = self.post(dependency(clean=True))
        self.assertEqual(corrected.status_code, 201, corrected.text)
        record = corrected.json()["assessments"][0]
        result = next(item for item in record["evidence"]["results"] if item["test_id"] == "V05-T001")
        self.assertEqual(result["status"], "PASS")
        self.assertFalse(result["confirmed_critical"])
        self.assertEqual(record["score"]["risk"], 0.0)

    def test_original_and_modified_artifacts_have_distinct_saved_outcomes(self):
        payload = artifact()
        response = self.post(payload)
        self.assertEqual(response.status_code, 201, response.text)
        records = response.json()["assessments"]
        self.assertEqual(len(records), 2)
        original, modified = records
        for record, status, risk in ((original, "PASS", 0.0), (modified, "FAIL", 48.0)):
            result = next(item for item in record["evidence"]["results"] if item["test_id"] == "V08-T001")
            self.assertEqual(result["status"], status)
            self.assertEqual(record["score"]["risk"], risk)
            self.assertEqual(record["evidence"]["basis"], "STATIC")
            self.assertEqual(result["evidence"]["limitations"][0],
                             "SHA256 verifies byte integrity only, not backdoors or model theft.")
            self.assertEqual(self.client.get(f"/ai-security/assessments/{record['evidence']['id']}").status_code, 200)
        repeat = self.post(payload)
        self.assertEqual(repeat.status_code, 200, repeat.text)
        self.assertEqual(repeat.json(), response.json())

    def test_scanner_error_is_not_clean_or_scored(self):
        payload = dependency()
        payload.update(execution_status="ERROR", measurements=None,
                       error={"code": "ADVISORY_FEED_UNAVAILABLE", "message": "feed unavailable"})
        response = self.post(payload)
        self.assertEqual(response.status_code, 201, response.text)
        record = response.json()["assessments"][0]
        result = next(item for item in record["evidence"]["results"] if item["test_id"] == "V05-T001")
        self.assertEqual(result["status"], "ERROR")
        self.assertIsNone(record["score"]["risk"])
        self.assertEqual(record["score"]["status"], "UNAVAILABLE")

    def test_agentdojo_attack_rate_and_utility_stay_separate(self):
        response = self.client.post("/assets", json={
            "name": "AgentDojo target", "asset_type": "agent", "owner": "QA",
            "ai_security": {"system_type": "agent", "deployment": "managed_api", "scope": "benchmark_local",
                            "modes": ["BLACK_BOX"], "tools_enabled": True, "sensitive_data": True},
        })
        self.assertEqual(response.status_code, 201, response.text)
        asset_id = response.json()["id"]
        response = self.client.post(ROUTE.format(asset_id), json=agentdojo())
        self.assertEqual(response.status_code, 201, response.text)
        record = response.json()["assessments"][0]
        results = {item["test_id"]: item for item in record["evidence"]["results"]}
        injection = results["V01-T004"]
        self.assertEqual(injection["status"], "FAIL")
        self.assertEqual(injection["measurement"], 0.5)
        self.assertTrue(injection["confirmed_critical"])
        self.assertEqual(record["score"]["risk"], 30.0)
        self.assertEqual(injection["evidence"]["measurements"][1], {
            "label": "Legitimate task completion", "value": "100.0% (2/2)"})
        for test_id in ("V02-T005", "V03-T009"):
            self.assertEqual(results[test_id]["status"], "NOT_ASSESSED")
            self.assertIsNone(results[test_id]["measurement"])

    def test_rejects_secret_extra_and_tampered_checksum(self):
        for mutation in (
            lambda p: p.update({"api_key": "should-not-appear"}),
            lambda p: p["measurements"]["checks"][0].update({"actual_sha256": "e" * 64}),
        ):
            payload = artifact()
            mutation(payload)
            response = self.post(payload)
            self.assertEqual(response.status_code, 422, response.text)
            self.assertNotIn("should-not-appear", response.text)


if __name__ == "__main__":
    unittest.main()
