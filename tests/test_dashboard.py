"""The local UI serves public assets only and leaves inventory state unchanged."""

import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import create_app


class DashboardTests(unittest.TestCase):
    def test_dashboard_and_assets_are_available_with_restrictive_document_headers(self):
        with tempfile.TemporaryDirectory() as directory:
            with TestClient(create_app(Path(directory) / "inventory.sqlite3")) as client:
                response = client.get("/")
                self.assertEqual(response.status_code, 200)
                self.assertTrue(response.headers["content-type"].startswith("text/html"))
                self.assertIn("script-src 'self'", response.headers["content-security-policy"])
                self.assertNotIn("unsafe-inline", response.headers["content-security-policy"])
                self.assertEqual(response.headers["x-content-type-options"], "nosniff")
                assessment = client.get("/assessment")
                self.assertEqual(assessment.status_code, 200)
                self.assertIn("Vulnerability assessment", assessment.text)
                self.assertEqual(assessment.headers["content-security-policy"], response.headers["content-security-policy"])
                for path in ("/static/dashboard.js", "/static/dashboard.css",
                             "/static/assessment.js", "/static/assessment.css"):
                    self.assertEqual(client.get(path).status_code, 200)
                self.assertEqual(client.get("/assets").json(), [])
                self.assertEqual(client.get("/scans").json(), [])

    def test_static_mount_does_not_expose_python_or_missing_files(self):
        with tempfile.TemporaryDirectory() as directory:
            with TestClient(create_app(Path(directory) / "inventory.sqlite3")) as client:
                for path in ("/static/missing.js", "/static/..%2Fmodels.py", "/static/..%2F..%2Frequirements.txt"):
                    self.assertEqual(client.get(path).status_code, 404)


if __name__ == "__main__":
    unittest.main()
