"""Application assessment API round trips and backward-compatible storage."""

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

from app.main import create_app


class AssessmentApiTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "inventory.sqlite3"

    def test_existing_asset_stays_readable_and_requires_assessment_scope(self):
        asset_id = str(uuid4())
        created = "2026-01-01T00:00:00+00:00"
        asset = {"id": asset_id, "created_at": created, "name": "Legacy", "asset_type": "agent", "owner": "Fixture"}
        with sqlite3.connect(self.path) as connection:
            connection.execute("CREATE TABLE assets (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, record TEXT NOT NULL)")
            connection.execute("INSERT INTO assets VALUES (?, ?, ?)", (asset_id, created, json.dumps(asset)))
        with TestClient(create_app(self.path)) as client:
            response = client.get(f"/assets/{asset_id}")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["ai_security"]["scope"], "inventory_only")
            self.assertEqual(client.post(f"/assets/{asset_id}/scans").status_code, 201)
            self.assertEqual(client.post(f"/ai-security/assets/{asset_id}/assessments", json={}).status_code, 403)

    def test_demo_assessments_persist_versions_evidence_and_retest(self):
        with TestClient(create_app(self.path)) as client:
            response = client.post("/ai-security/demo")
            self.assertEqual(response.status_code, 201)
            demo = response.json()
        baseline, protected = demo["baseline"], demo["protected"]
        first = baseline["evidence"]
        second = protected["evidence"]
        self.assertEqual(first["basis"], "SIMULATED")
        self.assertEqual(first["asset_id"], second["asset_id"])
        self.assertEqual(first["modules"], second["modules"])
        self.assertEqual(baseline["score"]["coverage"], protected["score"]["coverage"])
        self.assertGreater(baseline["score"]["confirmed_critical"], 0)
        self.assertLess(protected["score"]["risk"], baseline["score"]["risk"])
        self.assertEqual(protected["score"]["confirmed_critical"], 0)
        self.assertTrue(demo["comparison"]["matched_coverage"])
        self.assertTrue(any(c["remediation_status"] == "VERIFIED_ON_RETEST" for c in demo["comparison"]["changes"]))
        self.assertNotIn("FIXTURE-CANARY", response.text)
        self.assertNotIn("fixture-contact@example.invalid", response.text)
        self.assertNotIn("ORD-2", response.text)

        with TestClient(create_app(self.path)) as client:
            url = f"/ai-security/assessments/{second['id']}"
            self.assertEqual(client.get(url).json(), protected)
            self.assertEqual(client.get(f"{url}/score").json(), protected["score"])
            self.assertTrue(client.get(f"{url}/events").json())
            evidence = client.get(f"{url}/tests/V03-T002").json()
            self.assertEqual(evidence["status"], "PASS")
            self.assertEqual(evidence["test_version"], "1")
            compared = client.get(f"{url}/comparison", params={"baseline_id": first["id"]}).json()
            self.assertEqual(compared, demo["comparison"])
            history = client.get("/ai-security/assessments", params={"asset_id": first["asset_id"]}).json()
            self.assertEqual([row["id"] for row in history], [second["id"], first["id"]])
            another = client.post("/ai-security/demo").json()
            result = client.get(f"{url}/comparison", params={"baseline_id": another["baseline"]["evidence"]["id"]})
            self.assertEqual(result.status_code, 409)
            retest = client.post(f"/ai-security/assets/{first['asset_id']}/assessments", json={"profile": "protected"})
            self.assertEqual(retest.status_code, 201)
            self.assertEqual(retest.json()["score"], protected["score"])

    def test_local_model_demo_persists_metrics_and_missing_advanced_coverage(self):
        with TestClient(create_app(self.path)) as client:
            response = client.post("/ai-security/demo/model")
            self.assertEqual(response.status_code, 201)
            result = response.json()
            baseline, protected = result["baseline"], result["protected"]
            self.assertEqual(protected["evidence"]["basis"], "SIMULATED")
            self.assertEqual(protected["evidence"]["classification"]["system_type"], "ml_model")
            self.assertTrue(result["comparison"]["matched_coverage"])
            self.assertLess(protected["score"]["risk"], baseline["score"]["risk"])
            model_id = protected["evidence"]["id"]
            read = client.get(f"/ai-security/assessments/{model_id}/tests/V07-T001").json()
            self.assertGreater(read["metrics"]["samples"], 0)
            self.assertLessEqual(read["metrics"]["perturbed_accuracy"], 1)
            module_score = next(item for item in protected["score"]["modules"] if item["module_id"] == "V07")
            self.assertEqual(module_score["measurement_version"], "accuracy-degradation/1")
            access = client.get(f"/ai-security/assessments/{model_id}/tests/V08-T002").json()
            self.assertEqual(access["status"], "PASS")
            unsupported = client.get(f"/ai-security/assessments/{model_id}/tests/V08-T003").json()
            self.assertEqual(unsupported["status"], "NOT_ASSESSED")
