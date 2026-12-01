"""Export fidelity, repeatability, historical reads, and safe Markdown text."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit
from uuid import uuid4

from fastapi.testclient import TestClient

from app.main import create_app
from app.models import Asset
from app.reports import build_report, render_json, render_markdown
from app.scans import build_scan


class ReportTests(unittest.TestCase):
    def scan(self, **changes):
        data = {
            "name": "Demo", "asset_type": "agent", "owner": "Platform",
            "endpoint_url": "http://example.invalid/v1",
            "security": {"authentication_enabled": False, "internet_exposed": True, "permissions": ["admin"]},
            **changes,
        }
        return build_scan(Asset(**data))

    def test_json_preserves_saved_evidence_and_counts_finding_severity(self):
        scan = self.scan()
        report = json.loads(render_json(scan))
        self.assertEqual(report["scan"], scan.model_dump(mode="json"))
        self.assertEqual(report["summary"]["findings_by_severity"], {"high": 2, "medium": 2})
        self.assertEqual(report["summary"]["checks"], {"passed": 0, "failed": 4, "unknown": 0})
        self.assertEqual(report["basis"], "declared_configuration")
        self.assertEqual(report["schema_version"], "1")

    def test_unknown_controls_remain_visible_without_an_all_clear_verdict(self):
        scan = self.scan(endpoint_url=None, security={})
        report = build_report(scan)
        self.assertEqual(report["summary"]["checks"]["unknown"], 4)
        self.assertEqual(report["scan"]["findings"], [])
        markdown = render_markdown(scan)
        self.assertIn("| unknown checks | 4 |", markdown)
        self.assertIn("Review unknown checks separately", markdown)

    def test_exports_are_repeatable_without_mutating_scan_or_reference_catalog(self):
        scan = self.scan()
        before = scan.model_dump_json()
        self.assertEqual(render_json(scan), render_json(scan))
        self.assertEqual(render_markdown(scan), render_markdown(scan))
        report = build_report(scan)
        report["references"][0]["related_rule_ids"].append("changed")
        self.assertNotIn("changed", build_report(scan)["references"][0]["related_rule_ids"])
        self.assertEqual(scan.model_dump_json(), before)

    def test_markdown_escapes_html_links_tables_and_multiline_asset_text(self):
        hostile = '<script>alert(1)</script>\n# forged | [click](javascript:alert(1))\n```'
        text = render_markdown(self.scan(name=hostile))
        self.assertNotIn("<script>", text)
        self.assertNotIn("\n# forged", text)
        self.assertNotIn("[click](", text)
        self.assertIn("\\|", text)
        self.assertIn("&lt;script&gt;", text)

    def test_references_are_versioned_context_on_official_domains(self):
        references = build_report(self.scan())["references"]
        self.assertEqual(len(references), 4)
        self.assertTrue(any(reference["id"].startswith("nist-") for reference in references))
        for reference in references:
            parsed = urlsplit(reference["url"])
            self.assertEqual(parsed.scheme, "https")
            self.assertIn(parsed.hostname, {"api-security.owasp.org", "www.nist.gov"})
            self.assertTrue(reference["relationship"])

    def test_api_downloads_remain_identical_after_asset_deletion_and_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "inventory.sqlite3"
            with TestClient(create_app(database)) as client:
                asset = client.post("/assets", json={"name": "Demo", "asset_type": "agent", "owner": "Platform"}).json()
                scan = client.post(f"/assets/{asset['id']}/scans").json()
                path = f"/scans/{scan['id']}/report"
                original = {}
                for format, extension, media in (("json", "json", "application/json"), ("markdown", "md", "text/markdown"), ("csv", "csv", "text/csv")):
                    response = client.get(path, params={"format": format})
                    self.assertEqual(response.status_code, 200)
                    self.assertTrue(response.headers["content-type"].startswith(media))
                    self.assertEqual(response.headers["x-content-type-options"], "nosniff")
                    self.assertIn(f"scan-{scan['id']}.{extension}", response.headers["content-disposition"])
                    original[format] = response.content
                self.assertEqual(client.delete(f"/assets/{asset['id']}").status_code, 204)
            with patch("app.scans.evaluate_asset", side_effect=RuntimeError("No reevaluation")):
                with TestClient(create_app(database)) as restarted:
                    for format, content in original.items():
                        self.assertEqual(restarted.get(path, params={"format": format}).content, content)

    def test_report_api_rejects_missing_ids_invalid_uuids_and_unknown_formats(self):
        with tempfile.TemporaryDirectory() as directory:
            with TestClient(create_app(Path(directory) / "inventory.sqlite3")) as client:
                self.assertEqual(client.get(f"/scans/{uuid4()}/report").status_code, 404)
                self.assertEqual(client.get("/scans/invalid/report").status_code, 422)
                self.assertEqual(client.get(f"/scans/{uuid4()}/report?format=html").status_code, 422)


if __name__ == "__main__":
    unittest.main()
