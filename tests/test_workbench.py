"""Filtering and observation-workbench API regressions with isolated state."""

import tempfile
import csv
import io
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import create_app


class WorkbenchTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = Path(directory.name) / "inventory.sqlite3"
        self.client = TestClient(create_app(self.database))
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)

    def asset(self, **changes):
        response = self.client.post("/assets", json={"name": "Demo", "owner": "Team", "asset_type": "agent", **changes})
        self.assertEqual(response.status_code, 201)
        return response.json()

    def test_inventory_filters_combine_before_pagination(self):
        self.asset(name="Other", asset_type="model")
        first = self.asset(name="Support one", environment="production")
        second = self.asset(name="Support two", environment="production")
        self.asset(name="Support dev")
        response = self.client.get("/assets", params={"q": "SUPPORT", "asset_type": "agent", "environment": "production", "offset": 1, "limit": 1})
        self.assertEqual(response.json(), [second])
        self.assertNotEqual(first["id"], second["id"])

    def test_search_treats_wildcards_and_sql_text_as_literals(self):
        expected = self.asset(name="literal_%' OR 1=1 --")
        self.asset(name="unrelated")
        self.assertEqual(self.client.get("/assets", params={"q": "_%' OR 1=1"}).json(), [expected])
        self.assertEqual(len(self.client.get("/assets", params={"q": "   "}).json()), 2)
        self.assertEqual(self.client.get("/assets?asset_type=bad").status_code, 422)
        self.assertEqual(self.client.get("/assets?environment=bad").status_code, 422)
        self.assertEqual(self.client.get("/assets", params={"q": "x" * 121}).status_code, 422)

    def test_inventory_exports_preserve_data_and_bound_filtered_pages(self):
        expected = self.asset(name="=SUM(1,2)", owner="@formula", tags=["comma,value"])
        self.asset(name="Other")
        response = self.client.get("/inventory/export?limit=1")
        self.assertEqual(response.json()["assets"], [expected])
        self.assertEqual(response.json()["next_offset"], 1)
        self.assertTrue(response.json()["has_more"])
        response = self.client.get("/inventory/export", params={"format": "csv", "q": "SUM"})
        row = list(csv.DictReader(io.StringIO(response.text)))[0]
        self.assertEqual(row["name"], "'=SUM(1,2)")
        self.assertEqual(row["owner"], "'@formula")
        self.assertEqual(row["permissions"], "null")
        self.assertEqual(row["tags"], '["comma,value"]')
        self.assertEqual(response.headers["x-export-has-more"], "false")
        self.assertEqual(self.client.get(f"/assets/{expected['id']}").json(), expected)
        self.assertEqual(self.client.get("/inventory/export?limit=1001").status_code, 422)

    def test_history_filters_use_saved_evidence_even_after_inventory_deletion(self):
        unknown = self.asset(name="Support unknown")
        self.client.post(f"/assets/{unknown['id']}/scans")
        exposed = self.asset(name="Support exposed", endpoint_url="http://example.invalid", security={"authentication_enabled": False, "internet_exposed": True, "permissions": ["admin"]})
        first = self.client.post(f"/assets/{exposed['id']}/scans").json()
        second = self.client.post(f"/assets/{exposed['id']}/scans").json()
        self.client.delete(f"/assets/{exposed['id']}")
        params = {"q": "SUPPORT", "has_findings": "true", "has_unknowns": "false", "limit": 1, "offset": 1, "asset_id": exposed["id"]}
        rows = self.client.get("/scans", params=params).json()
        self.assertEqual([s["id"] for s in rows], [first["id"]])
        self.assertNotEqual(first["id"], second["id"])
        rows = self.client.get("/scans?has_findings=false&has_unknowns=true").json()
        self.assertEqual([s["asset_id"] for s in rows], [unknown["id"]])
        self.assertEqual(self.client.get("/scans?has_findings=maybe").status_code, 422)

    def test_overview_counts_only_latest_observation_for_current_assets(self):
        self.assertEqual(self.client.get("/overview").json()["inventory_total"], 0)
        unscanned = self.asset(asset_type="model")
        asset = self.asset(endpoint_url="http://example.invalid", security={"authentication_enabled": False})
        self.client.post(f"/assets/{asset['id']}/scans")
        self.client.put(f"/assets/{asset['id']}", json={"name": "Fixed", "owner": "Team", "asset_type": "agent", "endpoint_url": "https://example.invalid", "security": {"authentication_enabled": True, "internet_exposed": False, "permissions": []}})
        self.client.post(f"/assets/{asset['id']}/scans")
        summary = self.client.get("/overview").json()
        self.assertEqual(summary["inventory_total"], 2)
        self.assertEqual(summary["assets_without_saved_scans"], 1)
        self.assertEqual(summary["saved_scan_total"], 2)
        self.assertEqual(summary["latest_observation_checks"], {"passed": 4, "failed": 0, "unknown": 0})
        self.assertEqual(summary["by_type"], {"model": 1, "endpoint": 0, "agent": 1})
        self.client.delete(f"/assets/{asset['id']}")
        summary = self.client.get("/overview").json()
        self.assertEqual(summary["inventory_total"], 1)
        self.assertEqual(summary["saved_scan_total"], 2)
        self.assertEqual(summary["assets_with_saved_scans"], 0)
        self.assertEqual(summary["latest_observation_checks"], {"passed": 0, "failed": 0, "unknown": 0})
        self.assertEqual(self.client.get(f"/assets/{unscanned['id']}").status_code, 200)
