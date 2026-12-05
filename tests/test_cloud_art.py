"""Tests for the product handoff to the isolated, fixed ART workload."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.ai_security.cloud import CloudJobs
from app.inventory import InventoryStore
from app.main import create_app


class CloudJobsTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.inventory = InventoryStore(self.root / "inventory.sqlite3")
        self.inventory.initialize()
        self.jobs = CloudJobs(self.root, self.inventory)

    async def test_result_is_scored_once_across_restart(self):
        (self.root / ".worker-ready").touch()
        job = (await self.jobs.create())["id"]
        self.assertEqual(self.jobs.status(job)["status"], "queued")
        self.jobs.marker(job, "request").rename(self.jobs.marker(job, "running"))
        self.assertEqual(self.jobs.status(job)["status"], "running")
        self.jobs.marker(job, "result.json").write_text(json.dumps({
            "schema_version": "1.0", "run_id": str(uuid4()), "basis": "BENCHMARK",
            "framework": "art", "framework_version": "1.20.1", "scenario": "art-iris-fixed-variation-v1",
            "scenario_version": "1", "model": "sklearn-decision-tree", "model_version": "1.6.1",
            "dataset": "sklearn-iris", "assessment_mode": "BLACK_BOX", "execution_status": "COMPLETED",
            "observed_at": "2026-01-01T00:00:00Z", "duration_ms": 42, "inference_requests": 0,
            "measurements": {"sample_count": 45, "baseline_correct": 44, "varied_correct": 43,
                             "stable_predictions": 42},
        }))
        self.jobs.marker(job, "running").unlink()
        restarted = CloudJobs(self.root, self.inventory)
        await restarted.collect()
        recorded = restarted.status(job)
        self.assertEqual(recorded["status"], "complete")
        self.assertIsNotNone(self.inventory.get_assessment(recorded["assessment_id"]))
        await restarted.collect()
        self.assertEqual(len(self.inventory.list_assessments(None, 10, 0)), 1)

    async def test_one_active_job_and_cancelled_evidence_is_discarded(self):
        with self.assertRaises(HTTPException) as unavailable:
            await self.jobs.create()
        self.assertEqual(unavailable.exception.status_code, 503)
        (self.root / ".worker-ready").touch()
        job = (await self.jobs.create())["id"]
        with self.assertRaises(HTTPException) as conflict:
            await self.jobs.create()
        self.assertEqual(conflict.exception.status_code, 409)
        self.assertEqual((await self.jobs.cancel(job))["status"], "cancelled")
        self.jobs.marker(job, "result.json").write_text("{}")
        await self.jobs.collect()
        self.assertEqual(self.jobs.status(job)["status"], "cancelled")
        self.assertEqual(self.inventory.list_assessments(None, 10, 0), [])

    async def test_invalid_result_is_an_error(self):
        (self.root / ".worker-ready").touch()
        job = (await self.jobs.create())["id"]
        self.jobs.marker(job, "result.json").write_text("{}")
        await self.jobs.collect()
        self.assertEqual(self.jobs.status(job)["status"], "error")
        self.assertEqual(self.inventory.list_assessments(None, 10, 0), [])


class CloudApiTests(unittest.TestCase):
    def test_cloud_is_opt_in(self):
        with TemporaryDirectory() as directory:
            with TestClient(create_app(Path(directory) / "inventory.sqlite3")) as client:
                self.assertFalse(client.get("/ai-security/cloud/art").json()["enabled"])
                self.assertEqual(client.post("/ai-security/cloud/art/jobs").status_code, 404)
