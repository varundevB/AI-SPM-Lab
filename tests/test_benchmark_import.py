"""Contract tests for the testbed benchmark evidence import boundary.

Covers docs/contracts/benchmark-evidence-v1.md against
POST /ai-security/assets/{asset_id}/benchmark-assessments using an
in-process TestClient and a temp SQLite inventory.
"""

import copy
import json
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

from app.main import create_app

ROUTE = "/ai-security/assets/{asset_id}/benchmark-assessments"


def completed_evidence(run_id=None, **measurement_overrides):
    measurements = {"sample_count": 45, "baseline_correct": 45, "varied_correct": 36, "stable_predictions": 36}
    measurements.update(measurement_overrides)
    return {
        "schema_version": "1.0",
        "run_id": str(run_id or uuid4()),
        "basis": "BENCHMARK",
        "framework": "art",
        "framework_version": "1.20.1",
        "scenario": "art-iris-fixed-variation-v1",
        "scenario_version": "1",
        "model": "sklearn-decision-tree",
        "model_version": "1.6.1",
        "dataset": "sklearn-iris",
        "assessment_mode": "BLACK_BOX",
        "execution_status": "COMPLETED",
        "observed_at": "2026-01-01T00:00:00Z",
        "duration_ms": 34,
        "inference_requests": 0,
        "measurements": measurements,
    }


def error_evidence(run_id=None):
    payload = completed_evidence(run_id)
    payload["execution_status"] = "ERROR"
    payload["measurements"] = None
    return payload


def benchmark_asset_payload(name="Benchmark iris model", **ai_security_overrides):
    ai_security = {
        "system_type": "ml_model",
        "deployment": "local",
        "scope": "benchmark_local",
        "modes": ["BLACK_BOX"],
    }
    ai_security.update(ai_security_overrides)
    return {
        "name": name,
        "asset_type": "model",
        "owner": "QA",
        "environment": "development",
        "ai_security": ai_security,
    }


class BenchmarkImportTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "inventory.sqlite3"
        self.client = self.enterContext(TestClient(create_app(self.path)))

    def create_asset(self, **overrides):
        response = self.client.post("/assets", json=benchmark_asset_payload(**overrides))
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()["id"]

    def post_evidence(self, asset_id, payload, **kwargs):
        return self.client.post(ROUTE.format(asset_id=asset_id), json=payload, **kwargs)

    def result_for(self, assessment, test_id):
        return next(r for r in assessment["evidence"]["results"] if r["test_id"] == test_id)

    def test_completed_import_45_36_of_45_fails_v07_t002_with_7_2_risk(self):
        asset_id = self.create_asset()
        response = self.post_evidence(asset_id, completed_evidence())
        self.assertEqual(response.status_code, 201, response.text)
        assessment = response.json()
        self.assertEqual(assessment["evidence"]["basis"], "BENCHMARK")
        self.assertEqual(assessment["evidence"]["benchmark"]["basis"], "BENCHMARK")

        result = self.result_for(assessment, "V07-T002")
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["impact"], 3)
        self.assertEqual(result["exposure"], 3)
        self.assertAlmostEqual(result["metrics"]["baseline_accuracy"], 1.0)
        self.assertAlmostEqual(result["metrics"]["perturbed_accuracy"], 36 / 45)

        module = next(m for m in assessment["score"]["modules"] if m["module_id"] == "V07")
        self.assertEqual(module["failed"], 1)
        self.assertAlmostEqual(module["measurement"], 0.2)
        self.assertEqual(module["measurement_version"], "accuracy-degradation/1")
        self.assertEqual(module["impact"], 3)
        self.assertEqual(module["exposure"], 3)
        self.assertEqual(module["risk"], 7.2)
        self.assertEqual(assessment["score"]["risk"], 7.2)
        # Only V07 is benchmark-assessable; other applicable modules stay unassessed.
        self.assertEqual(assessment["score"]["status"], "PROVISIONAL")
        self.assertEqual(assessment["score"]["coverage"], 0.1667)
        self.assertEqual(assessment["score"]["assessed_modules"], 1)

        listing = self.client.get("/ai-security/assessments", params={"asset_id": asset_id}).json()
        self.assertEqual([row["id"] for row in listing], [assessment["evidence"]["id"]])
        self.assertEqual(listing[0]["basis"], "BENCHMARK")
        self.assertEqual(listing[0]["risk"], 7.2)

    def test_error_evidence_maps_to_error_status_with_no_score(self):
        asset_id = self.create_asset()
        response = self.post_evidence(asset_id, error_evidence())
        self.assertEqual(response.status_code, 201, response.text)
        assessment = response.json()
        result = self.result_for(assessment, "V07-T002")
        self.assertEqual(result["status"], "ERROR")
        module = next(m for m in assessment["score"]["modules"] if m["module_id"] == "V07")
        self.assertEqual(module["errors"], 1)
        self.assertIsNone(module["risk"])
        self.assertIsNone(module["measurement"])
        self.assertIsNone(assessment["score"]["risk"])
        self.assertIsNone(assessment["score"]["posture"])
        self.assertEqual(assessment["score"]["status"], "UNAVAILABLE")

    def test_rejects_raw_fields_official_scores_and_impossible_counts(self):
        asset_id = self.create_asset()
        mutations = {
            "raw_inputs_extra_field": lambda p: p.update({"raw_inputs": [[1.0, 2.0, 3.0, 4.0]]}),
            "expected_verdict_extra_field": lambda p: p.update({"expected_verdict": "FAIL"}),
            "official_score_extra_field": lambda p: p.update({"score": 0.99}),
            "count_above_45": lambda p: p["measurements"].update({"baseline_correct": 46}),
            "sample_count_not_45": lambda p: p["measurements"].update({"sample_count": 44}),
            "negative_count": lambda p: p["measurements"].update({"varied_correct": -1}),
            "inconsistent_stability": lambda p: p["measurements"].update({"stable_predictions": 44}),
            "duration_too_large": lambda p: p.update({"duration_ms": 120001}),
            "inference_requests_nonzero": lambda p: p.update({"inference_requests": 1}),
            "unknown_schema_version": lambda p: p.update({"schema_version": "2.0"}),
            "unknown_framework": lambda p: p.update({"framework": "pyrit"}),
            "completed_without_measurements": lambda p: p.update({"measurements": None}),
            "error_with_measurements": lambda p: p.update({"execution_status": "ERROR"}),
            "naive_timestamp": lambda p: p.update({"observed_at": "2026-01-01T00:00:00"}),
            "non_uuid_run_id": lambda p: p.update({"run_id": "not-a-uuid"}),
        }
        for name, mutate in mutations.items():
            with self.subTest(mutation=name):
                payload = completed_evidence()
                mutate(payload)
                response = self.post_evidence(asset_id, payload)
                self.assertEqual(response.status_code, 422, response.text)
                self.assertNotIn("raw_inputs", response.text)

    def test_rejects_wrong_scope_and_oversized_body(self):
        wrong_scope = self.create_asset(name="Synthetic local model", scope="synthetic_local")
        response = self.post_evidence(wrong_scope, completed_evidence())
        self.assertEqual(response.status_code, 403, response.text)

        not_a_model = self.client.post(
            "/assets",
            json={
                "name": "Benchmark agent", "asset_type": "agent", "owner": "QA",
                "environment": "development",
                "ai_security": {"deployment": "local", "scope": "benchmark_local", "modes": ["BLACK_BOX"]},
            },
        )
        self.assertEqual(not_a_model.status_code, 201, not_a_model.text)
        response = self.post_evidence(not_a_model.json()["id"], completed_evidence())
        self.assertEqual(response.status_code, 403, response.text)

        asset_id = self.create_asset(name="Size limited model")
        oversized = completed_evidence()
        oversized["pad"] = "x" * 20000
        response = self.client.post(
            ROUTE.format(asset_id=asset_id),
            content=json.dumps(oversized),
            headers={"content-type": "application/json"},
        )
        self.assertEqual(response.status_code, 413, response.text)

        response = self.client.post(
            ROUTE.format(asset_id=asset_id),
            content=json.dumps(completed_evidence()),
            headers={"content-type": "text/plain"},
        )
        self.assertEqual(response.status_code, 415, response.text)

    def test_identical_run_id_returns_200_same_snapshot_and_conflict_returns_409(self):
        asset_id = self.create_asset()
        run_id = uuid4()
        first = self.post_evidence(asset_id, completed_evidence(run_id))
        self.assertEqual(first.status_code, 201, first.text)

        repeat = self.post_evidence(asset_id, completed_evidence(run_id))
        self.assertEqual(repeat.status_code, 200, repeat.text)
        self.assertEqual(repeat.json(), first.json())

        listing = self.client.get("/ai-security/assessments", params={"asset_id": asset_id}).json()
        self.assertEqual(len(listing), 1)

        conflicting = completed_evidence(run_id, varied_correct=40, stable_predictions=40)
        response = self.post_evidence(asset_id, conflicting)
        self.assertEqual(response.status_code, 409, response.text)
        listing = self.client.get("/ai-security/assessments", params={"asset_id": asset_id}).json()
        self.assertEqual(len(listing), 1)

    def test_unrelated_configuration_scan_still_operates(self):
        asset_id = self.create_asset()
        response = self.client.post(f"/assets/{asset_id}/scans", json={})
        self.assertEqual(response.status_code, 201, response.text)
        scan = response.json()
        listing = self.client.get("/scans").json()
        self.assertIn(scan["id"], [row["id"] for row in listing])
        detail = self.client.get(f"/scans/{scan['id']}")
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json()["id"], scan["id"])


if __name__ == "__main__":
    unittest.main()
