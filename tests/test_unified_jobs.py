"""Bounded unified cloud job submission, collection and cancellation tests."""

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from uuid import UUID

from fastapi.testclient import TestClient

from app.main import create_app
from tests.test_external_import import artifact


class ResultStatusTests(unittest.TestCase):
    def test_partial_observation_never_becomes_complete_or_error_free(self):
        from app.ai_security.unified import result_status
        self.assertEqual(result_status({"status": "COMPLETED", "evidence": [{"execution_status": "PARTIAL"}]}, 1), "partial")
        self.assertEqual(result_status({"status": "COMPLETED", "evidence": [{"execution_status": "COMPLETED"}]}, 2), "complete")
        self.assertEqual(result_status({"status": "ERROR", "evidence": []}, 0), "error")


class UnifiedJobsTests(unittest.TestCase):
    def setUp(self):
        self.spool = tempfile.TemporaryDirectory()
        self.addCleanup(self.spool.cleanup)
        self.environment = mock.patch.dict(os.environ, {"AI_SPM_CLOUD_JOBS": self.spool.name})
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.client = self.enterContext(TestClient(create_app(Path(self.spool.name) / "db.sqlite3")))
        self.spool_path = Path(self.spool.name)

    def asset(self, **overrides):
        security = {
            "system_type": "ml_model", "deployment": "local", "scope": "benchmark_local",
            "modes": ["WHITE_BOX"], "model_artifacts": True, "source_available": False,
        }
        security.update(overrides.pop("ai_security", {}))
        response = self.client.post("/assets", json={
            "name": "Unified fixture", "asset_type": "model", "owner": "QA", "ai_security": security, **overrides,
        })
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()["id"]

    def ready(self, mode="static"):
        (self.spool_path / f".unified-{mode}-ready").touch()

    def test_profile_options_and_static_evidence_collection(self):
        asset_id = self.asset()
        options = self.client.get("/ai-security/unified/options").json()
        assert options["profiles"]["deep"]["max_requests"] == 120
        self.assertEqual(self.client.post("/ai-security/unified/jobs", json={
            "asset_id": asset_id, "profile": "quick",
        }).status_code, 503)
        self.ready()
        response = self.client.post("/ai-security/unified/jobs", json={"asset_id": asset_id, "profile": "quick"})
        self.assertEqual(response.status_code, 202, response.text)
        job_id = response.json()["id"]
        spec = json.loads((self.spool_path / f"{job_id}.unified-spec.json").read_text())
        self.assertEqual(spec["tasks"], ["artifact-integrity", "model-artifact-safety", "artifact-opcode-safety"])
        self.assertNotIn("secret", json.dumps(spec).lower())
        (self.spool_path / f"{job_id}.unified.result.json").write_text(json.dumps({
            "schema": "ai-spm-unified-result", "version": "1", "job_id": job_id,
            "status": "COMPLETED", "evidence": [artifact()], "errors": [],
        }))
        for _ in range(40):
            state = self.client.get(f"/ai-security/unified/jobs/{job_id}").json()
            if state["status"] != "saving":
                break
            time.sleep(0.05)
        self.assertEqual(state["status"], "complete", state)
        self.assertEqual(len(state["assessment_ids"]), 2)
        latest = self.client.get("/ai-security/unified/jobs/latest").json()
        self.assertTrue(latest["worker_ready"]["static"])
        self.assertEqual(latest["latest"]["id"], job_id)
        for assessment_id in state["assessment_ids"]:
            self.assertEqual(self.client.get(f"/ai-security/assessments/{assessment_id}").status_code, 200)

    def test_static_phase3_bundle_persists_secure_and_insecure_variants(self):
        asset_id = self.asset(ai_security={
            "system_type": "rag_application", "source_available": True, "training_data": True,
            "rag_enabled": True, "sensitive_data": True, "modes": ["WHITE_BOX", "GREY_BOX"],
        })
        self.ready()
        response = self.client.post("/ai-security/unified/jobs", json={"asset_id": asset_id, "profile": "quick"})
        self.assertEqual(response.status_code, 202, response.text)
        job_id = response.json()["id"]
        root = Path(__file__).with_name("fixtures")
        evidence = [json.loads((root / name).read_text()) for name in ("phase3-output.json", "phase3-data.json")]
        (self.spool_path / f"{job_id}.unified.result.json").write_text(json.dumps({
            "schema": "ai-spm-unified-result", "version": "1", "job_id": job_id,
            "status": "COMPLETED", "evidence": evidence, "errors": [],
        }))
        for _ in range(40):
            state = self.client.get(f"/ai-security/unified/jobs/{job_id}").json()
            if state["status"] != "saving":
                break
            time.sleep(0.05)
        self.assertEqual(state["status"], "complete", state)
        self.assertEqual(len(state["assessment_ids"]), 4)
        outcomes = []
        for assessment_id in state["assessment_ids"]:
            assessment = self.client.get(f"/ai-security/assessments/{assessment_id}").json()
            outcomes.append((assessment["evidence"]["profile"], assessment["score"]["risk"]))
        self.assertEqual(outcomes, [("baseline", 48.0), ("protected", 0.0), ("baseline", 48.0), ("protected", 0.0)])

    def test_cancellation_and_bounded_budget(self):
        asset_id = self.asset()
        self.ready()
        response = self.client.post("/ai-security/unified/jobs", json={
            "asset_id": asset_id, "profile": "quick", "max_requests": 21,
        })
        self.assertEqual(response.status_code, 422, response.text)
        response = self.client.post("/ai-security/unified/jobs", json={"asset_id": asset_id, "profile": "quick"})
        job_id = response.json()["id"]
        cancelled = self.client.delete(f"/ai-security/unified/jobs/{job_id}")
        self.assertEqual(cancelled.json()["status"], "cancelled")
        self.assertTrue((self.spool_path / f"{job_id}.cancel").exists())

    def test_blackbox_art_robustness_is_not_blocked_by_whitebox_requirements(self):
        asset_id = self.asset(ai_security={"source_available": True, "model_artifacts": False, "modes": ["BLACK_BOX"]})
        assets = self.client.get("/ai-security/unified/options").json()["assets"]
        asset = next(item for item in assets if str(item["id"]) == asset_id)
        self.assertEqual(asset["options"][0]["plan"]["tasks"], ["art-robustness"])

    def test_agent_plan_uses_registered_target_not_client_configuration(self):
        asset_id = self.asset(
            name="Agent benchmark", asset_type="agent", provider="Nebius Token Factory", model_name="approved/model",
            ai_security={"system_type": "agent", "deployment": "managed_api", "tools_enabled": True,
                         "model_artifacts": False, "source_available": True,
                         "modes": ["BLACK_BOX", "GREY_BOX", "WHITE_BOX"]},
        )
        self.ready("inference")
        response = self.client.post("/ai-security/unified/jobs", json={"asset_id": asset_id, "profile": "standard"})
        self.assertEqual(response.status_code, 202, response.text)
        job_id = response.json()["id"]
        spec = json.loads((self.spool_path / f"{job_id}.unified-spec.json").read_text())
        self.assertEqual(spec["model"], "approved/model")
        self.assertEqual(spec["execution"], "inference")
        self.assertEqual(spec["scenarios"], 2)
        self.assertEqual(spec["max_requests"], 50)
        self.assertEqual(spec["tasks"], ["agentdojo", "output-security"])


if __name__ == "__main__":
    unittest.main()
