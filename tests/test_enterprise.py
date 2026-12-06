"""NovaRetail reference registration and enterprise aggregation tests."""

import asyncio
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.enterprise import register_cloud_reference
from app.main import create_app


class EnterpriseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.client = self.enterContext(TestClient(create_app(Path(self.temp.name) / "db.sqlite3")))

    def counts(self):
        overview = self.client.get("/enterprise/novaretail")
        self.assertEqual(overview.status_code, 200, overview.text)
        return overview.json()

    def test_reference_registration_and_actual_aggregation(self):
        asyncio.run(register_cloud_reference(self.client.app.state.inventory))
        response = self.counts()
        self.assertIs(response["demonstration"], True)
        self.assertIsNone(response["overall_rating"])
        self.assertEqual(len(response["assets"]), 2)
        latest = []
        for asset in response["assets"]:
            self.assertTrue(asset["name"].startswith("NovaRetail · "))
            self.assertIn(asset["department"], {"Customer Support", "Data & Analytics"})
            self.assertIn(asset["latest"]["basis"], {"SIMULATED", "BENCHMARK", "STATIC"})
            self.assertIsNotNone(asset["latest"]["observed_at"])
            self.assertGreaterEqual(asset["latest"]["coverage"], 0.0)
            self.assertLessEqual(asset["latest"]["coverage"], 1.0)
            self.assertEqual(set(asset["latest"]["counts"]), {
                "PASS", "FAIL", "ERROR", "NOT_ASSESSED", "NOT_APPLICABLE",
            })
            latest.append(asset["latest"]["risk"])
            self.assertIsNotNone(asset["configuration"])
        self.assertIsNone(response["assessment_mean_risk"])  # Never blend unrelated benchmarks into a company score.

        before = self.counts()
        asyncio.run(register_cloud_reference(self.client.app.state.inventory))
        self.assertEqual(before, self.counts())

    def test_vulnerability_sections_reuse_registry_and_saved_checks(self):
        asyncio.run(register_cloud_reference(self.client.app.state.inventory))
        response = self.client.get("/enterprise/novaretail/vulnerabilities/V01")
        self.assertEqual(response.status_code, 200, response.text)
        section = response.json()
        self.assertEqual(section["module"]["id"], "V01")
        self.assertTrue(section["assets"])
        for asset in section["assets"]:
            self.assertIn("module_score", asset)
            self.assertTrue(asset["checks"])
            for check in asset["checks"]:
                self.assertIn(check["status"], {"PASS", "FAIL", "NOT_ASSESSED", "NOT_APPLICABLE", "ERROR"})
                self.assertIn("source_url", check["evidence"])
                self.assertIn("remediation", check)
        self.assertEqual(self.client.get("/enterprise/novaretail/vulnerabilities/V99").status_code, 404)

    def test_existing_benchmark_asset_is_tagged_without_duplication(self):
        payload = {
            "name": "AgentDojo Qwen3 cloud benchmark", "asset_type": "agent", "owner": "Benchmark source",
            "ai_security": {
                "system_type": "agent", "deployment": "managed_api", "scope": "benchmark_local",
                "tools_enabled": True, "sensitive_data": True, "modes": ["BLACK_BOX"],
            },
        }
        response = self.client.post("/assets", json=payload)
        asset_id = response.json()["id"]
        asyncio.run(register_cloud_reference(self.client.app.state.inventory))
        assets = self.client.get("/assets").json()
        matching = [item for item in assets if item["id"] == asset_id]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]["tags"], ["novaretail", "novaretail-department:customer-support"])
        self.assertIn("novaretail", matching[0]["name"].lower())


if __name__ == "__main__":
    unittest.main()
