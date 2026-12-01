"""Filtering and observation-workbench API regressions with isolated state."""

import tempfile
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
