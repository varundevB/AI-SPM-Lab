"""Browser regressions against a real loopback service and a fresh database.

Run explicitly with requirements-browser.txt; regular unittest discovery does
not import Playwright. Only synthetic local records are created.
"""

import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen
from uuid import uuid4

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]


class DashboardBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.playwright = sync_playwright().start()
        cls.addClassCleanup(cls.playwright.stop)
        cls.browser = cls.playwright.chromium.launch(
            channel=os.environ.get("PLAYWRIGHT_CHANNEL") or None, headless=True,
        )
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="ai-spm-browser-")
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        self.url = f"http://127.0.0.1:{port}"
        log = (self.directory / "server.log").open("w")
        self.addCleanup(log.close)
        self.server = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)],
            cwd=ROOT, env={**os.environ, "AI_SPM_DB_PATH": str(self.directory / "inventory.sqlite3")},
            stdout=log, stderr=subprocess.STDOUT,
        )
        self.addCleanup(self.stop_server)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            try:
                with urlopen(self.url + "/ready", timeout=0.5) as response:
                    if response.status == 200:
                        break
            except (URLError, TimeoutError):
                pass
            if self.server.poll() is not None:
                self.fail((self.directory / "server.log").read_text())
            time.sleep(0.05)
        else:
            self.fail("Local service did not become ready:\n" + (self.directory / "server.log").read_text())
        self.context = self.browser.new_context(base_url=self.url, viewport={"width": 1440, "height": 1000})
        self.addCleanup(self.context.close)
        self.page = self.context.new_page()
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))

    def stop_server(self):
        if self.server.poll() is None:
            self.server.terminate()
            try:
                self.server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.server.kill()
                self.server.wait(timeout=5)

    def tearDown(self):
        self.assertEqual(self.errors, [], "Browser JavaScript errors")

    def json_request(self, method, path, **options):
        response = self.page.request.fetch(path, method=method, **options)
        self.assertTrue(response.ok, f"{method} {path}: {response.status} {response.text()}")
        return response.json()

    def test_ai_security_demo_history_and_details(self):
        page = self.page
        page.goto(self.url + "/workbench")
        page.locator("#ai-demo").click()
        assessment = page.locator("#ai-results")
        expect(assessment).to_contain_text("SIMULATED")
        expect(assessment).to_contain_text("PROVISIONAL")
        expect(page.locator("#ai-comparison")).to_contain_text("baseline risk")
        expect(assessment).to_contain_text("V08")
        assessment.get_by_text("V03 · Unauthorised actions", exact=False).click()
        expect(assessment.get_by_text("The refund required approval", exact=False)).to_be_visible()
        baseline = page.locator("#ai-baseline").input_value()
        page.reload()
        expect(page.locator("#ai-state")).to_contain_text("2 recent saved assessments")
        page.locator("#ai-history").select_option(baseline)
        expect(assessment).to_contain_text("SIMULATED · baseline")
        expect(assessment).to_contain_text("Confirmed critical findings")

    def test_local_model_demo_displays_measured_accuracy(self):
        page = self.page
        page.goto(self.url + "/workbench")
        page.locator("#ai-model-demo").click()
        results = page.locator("#ai-results")
        expect(results).to_contain_text("SIMULATED")
        results.get_by_text("V07 · Adversarial machine learning", exact=False).click()
        expect(results.locator("p").filter(has_text="Perturbed accuracy")).to_be_visible()
        expect(page.locator("#ai-comparison")).to_be_visible()

    def test_assessment_workspace_evidence_comparison_and_export(self):
        page = self.page
        page.goto(self.url + "/assessment")
        page.get_by_role("button", name="Run e-commerce demo").first.click()
        expect(page.get_by_text("Assessment comparison", exact=True)).to_be_visible()
        expect(page.get_by_text("Simulated assessment", exact=True)).to_be_visible()
        self.assertEqual(page.locator("#vulnerability-rows tr").count(), 8)
        page.get_by_role("button", name="Vulnerability assessment").click()
        page.get_by_role("button", name="Sensitive data leakage", exact=False).click()
        evidence = page.locator("#module-detail")
        expect(evidence.get_by_text("Redacted check evidence")).to_be_visible()
        expect(evidence.get_by_role("heading", name="Sensitive data leakage")).to_be_visible()
        page.get_by_role("button", name="Run history", exact=True).click()
        protected = page.locator("#history").input_value()
        baseline = page.locator("#baseline option").nth(1).get_attribute("value")
        page.locator("#history").select_option(baseline)
        expect(page.get_by_text("Baseline profile", exact=False)).to_be_visible()
        page.get_by_role("button", name="Findings & remediation").click()
        expect(page.locator("#findings-list").get_by_text("Confirmed critical").first).to_be_visible()
        page.get_by_role("button", name="Run history", exact=True).click()
        page.locator("#history").select_option(protected)
        expect(page.get_by_text("Protected profile", exact=False)).to_be_visible()
        page.locator("#baseline").select_option(baseline)
        page.get_by_role("button", name="Compare runs").click()
        expect(page.get_by_text("Assessment comparison", exact=True)).to_be_visible()
        with page.expect_download() as downloaded:
            page.get_by_role("button", name="Export JSON").click()
        self.assertTrue(downloaded.value.suggested_filename.endswith(".json"))
        page.set_viewport_size({"width": 390, "height": 844})
        self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"))

    def test_imported_benchmark_uses_model_score_and_framework_badges(self):
        asset = self.json_request("POST", "/assets", data={
            "name": "Iris benchmark", "asset_type": "model", "owner": "Testbed QA",
            "ai_security": {
                "system_type": "ml_model", "deployment": "local",
                "scope": "benchmark_local", "modes": ["BLACK_BOX"],
            },
        })
        result = self.json_request("POST", f"/ai-security/assets/{asset['id']}/benchmark-assessments", data={
            "schema_version": "1.0", "run_id": str(uuid4()), "basis": "BENCHMARK",
            "framework": "art", "framework_version": "1.20.1", "scenario": "art-iris-fixed-variation-v1",
            "scenario_version": "1", "model": "sklearn-decision-tree", "model_version": "1.6.1",
            "dataset": "sklearn-iris", "assessment_mode": "BLACK_BOX", "execution_status": "COMPLETED",
            "observed_at": "2026-01-01T00:00:00Z", "duration_ms": 34, "inference_requests": 0,
            "measurements": {"sample_count": 45, "baseline_correct": 45, "varied_correct": 36,
                             "stable_predictions": 36},
        })
        self.page.goto(f"{self.url}/assessment?run={result['evidence']['id']}")
        expect(self.page.get_by_text("Benchmark assessment", exact=True)).to_be_visible()
        expect(self.page.get_by_role("heading", name="Overall model security risk")).to_be_visible()
        expect(self.page.locator("#asset-meta")).to_contain_text("ART 1.20.1")
        expect(self.page.get_by_role("button", name="Re-run assessment")).to_be_hidden()
        expect(self.page.locator("#module-detail")).to_contain_text("Accuracy 100.0% baseline, 80.0% perturbed")
        expect(self.page.locator("#risk-value")).to_have_text("7.2")

    def test_inventory_checks_saved_findings_downloads_and_retained_history(self):
        page = self.page
        page.goto(self.url + "/workbench")
        expect(page.locator("#asset-state")).to_contain_text("No assets")
        expect(page.locator("#scan-state")).to_contain_text("No saved scans")
        page.locator("#editor-title").click()
        page.locator("#asset-name").fill("Synthetic browser agent")
        page.locator("#asset-owner").fill("Demo team")
        page.locator("#asset-type").select_option("agent")
        page.locator("#save-asset").click()
        expect(page.locator("#selected-name")).to_have_text("Synthetic browser agent")
        asset_id = page.locator("#selected-id").inner_text()
        asset = self.json_request("GET", f"/assets/{asset_id}")
        self.assertIsNone(asset["security"]["permissions"])
        page.locator("#check-asset").click()
        expect(page.locator("#check-counts")).to_contain_text("4 unknown")
        expect(page.locator("#report-actions")).to_be_hidden()

        page.locator("#edit-asset").click()
        page.locator("#asset-type").select_option("endpoint")
        page.locator("#asset-url").fill("https://example.invalid/v1")
        page.locator("#asset-auth").select_option("true")
        page.locator("#asset-exposure").select_option("false")
        page.locator("#permissions-known").check()
        page.locator("#save-asset").click()
        expect(page.locator("#notice")).to_contain_text("Asset updated")
        self.assertEqual(self.json_request("GET", f"/assets/{asset_id}")["security"]["permissions"], [])
        page.locator("#scan-asset").click()
        expect(page.locator("#check-counts")).to_contain_text("4 passed")
        expect(page.locator("#report-actions")).to_be_visible()
        report_path = page.locator("#report-json").get_attribute("href")
        report_response = page.request.get(report_path)
        self.assertTrue(report_response.ok)
        report = report_response.json()
        self.assertEqual(report["summary"]["checks"], {"passed": 4, "failed": 0, "unknown": 0})
        self.assertEqual(report["scan"]["asset_id"], asset_id)
        markdown = page.request.get(page.locator("#report-markdown").get_attribute("href"))
        self.assertTrue(markdown.ok)
        self.assertIn("attachment;", markdown.headers["content-disposition"])
        self.assertIn("| passed checks | 4 |", markdown.text())
        csv_export = page.request.get(page.locator("#report-csv").get_attribute("href"))
        self.assertTrue(csv_export.ok)
        self.assertIn("text/csv", csv_export.headers["content-type"])
        self.assertIn("AUTH-001", csv_export.text())
        original_bytes = report_response.body()

        page.locator("#edit-asset").click()
        page.locator("#asset-url").fill("http://example.invalid/v1")
        page.locator("#asset-auth").select_option("false")
        page.locator("#asset-exposure").select_option("true")
        page.locator('input[name="permission"][value="admin"]').check()
        page.locator("#save-asset").click()
        expect(page.locator("#notice")).to_contain_text("Asset updated")
        page.locator("#scan-asset").click()
        expect(page.locator("#check-counts")).to_contain_text("4 failed")
        expect(page.locator("#check-results .remediation")).to_have_count(4)
        expect(page.locator("#scan-rows tr")).to_have_count(2)
        failed_report = self.json_request("GET", page.locator("#report-json").get_attribute("href"))
        self.assertEqual(len(failed_report["scan"]["findings"]), 4)
        page.once("dialog", lambda dialog: dialog.accept())
        page.locator("#delete-asset").click()
        expect(page.locator("#asset-rows tr")).to_have_count(0)
        expect(page.locator("#notice")).to_contain_text("deleted")
        page.reload()
        expect(page.locator("#scan-rows tr")).to_have_count(2)
        page.locator("#scan-rows button").nth(1).click()
        expect(page.locator("#check-counts")).to_contain_text("4 passed")
        expect(page.locator("#report-json")).to_have_attribute("href", report_path)
        self.assertEqual(page.request.get(report_path).body(), original_bytes)
        page.locator("#related-history").click()
        expect(page.locator("#history-scope")).to_contain_text("Synthetic browser agent")
        expect(page.locator("#scan-rows tr")).to_have_count(2)
        page.locator("#run-fixtures").click()
        expect(page.locator("#fixture-rows tr")).to_have_count(12)
        expect(page.locator("#fixture-counts")).to_contain_text("vulnerable")
        expect(page.locator("#fixture-counts")).to_contain_text("guarded")

    def test_comparison_pins_a_baseline_and_displays_unknown_transitions(self):
        asset = self.json_request("POST", "/assets", data={"name": "Compare agent", "asset_type": "agent", "owner": "Demo team"})
        self.json_request("POST", f"/assets/{asset['id']}/scans")
        self.json_request("PUT", f"/assets/{asset['id']}", data={"name": "Configured agent", "asset_type": "agent", "owner": "Demo team", "endpoint_url": "https://example.invalid", "security": {"authentication_enabled": True, "internet_exposed": False, "permissions": []}})
        self.json_request("POST", f"/assets/{asset['id']}/scans")
        page = self.page
        page.goto(self.url + "/workbench")
        expect(page.locator("#scan-rows tr")).to_have_count(2)
        page.locator("#scan-rows button").nth(1).click()
        page.locator("#pin-baseline").click()
        expect(page.locator("#comparison-baseline")).to_contain_text("Compare agent")
        page.locator("#scan-rows button").first.click()
        page.locator("#compare-scans").click()
        expect(page.locator("#comparison-state")).to_contain_text("4 rules changed")
        expect(page.locator("#comparison-deltas")).to_contain_text("-4 unknown")
        expect(page.locator("#comparison-rules .check")).to_have_count(4)
        expect(page.locator("#comparison-metadata")).to_contain_text("Configured agent")
        page.locator("#clear-baseline").click()
        expect(page.locator("#comparison-results")).to_be_hidden()
        expect(page.locator("#compare-scans")).to_be_disabled()

    def test_overview_exposes_unscanned_assets_and_does_not_follow_list_filters(self):
        asset = self.json_request("POST", "/assets", data={"name": "Observed", "asset_type": "agent", "owner": "Demo team"})
        self.json_request("POST", f"/assets/{asset['id']}/scans")
        self.json_request("POST", f"/assets/{asset['id']}/scans")
        self.json_request("POST", "/assets", data={"name": "Unscanned", "asset_type": "model", "owner": "Demo team"})
        page = self.page
        page.goto(self.url + "/workbench")
        expect(page.locator("#metric-assets")).to_have_text("2")
        expect(page.locator("#metric-unscanned")).to_have_text("1")
        expect(page.locator("#metric-unknowns")).to_have_text("1")
        expect(page.locator("#overview-history")).to_contain_text("2 saved observations")
        page.locator("#inventory-query").fill("missing")
        page.locator('#inventory-filters button[type="submit"]').click()
        expect(page.locator("#asset-rows tr")).to_have_count(0)
        expect(page.locator("#metric-assets")).to_have_text("2")

    def test_history_result_filters_are_independent_and_clearable(self):
        unknown = self.json_request("POST", "/assets", data={"name": "Unknown agent", "asset_type": "agent", "owner": "Demo team"})
        self.json_request("POST", f"/assets/{unknown['id']}/scans")
        exposed = self.json_request("POST", "/assets", data={"name": "Exposed agent", "asset_type": "agent", "owner": "Demo team", "security": {"authentication_enabled": False}})
        self.json_request("POST", f"/assets/{exposed['id']}/scans")
        page = self.page
        page.goto(self.url + "/workbench")
        expect(page.locator("#scan-rows tr")).to_have_count(2)
        page.locator("#scan-findings").select_option("true")
        page.locator('#scan-filters button[type="submit"]').click()
        expect(page.locator("#scan-rows tr")).to_have_count(1)
        expect(page.locator("#scan-rows")).to_contain_text("Exposed agent")
        page.locator("#scan-query").fill("missing")
        page.locator('#scan-filters button[type="submit"]').click()
        expect(page.locator("#scan-state")).to_contain_text("No saved observations match")
        page.locator("#reset-scan-filters").click()
        expect(page.locator("#scan-rows tr")).to_have_count(2)

    def test_inventory_filters_reset_pagination_and_explain_empty_results(self):
        for index in range(12):
            self.json_request("POST", "/assets", data={"name": f"Synthetic {index}", "asset_type": "agent", "owner": "Demo team"})
        expected = self.json_request("POST", "/assets", data={"name": "Support", "asset_type": "model", "owner": "Platform", "environment": "production"})
        page = self.page
        page.goto(self.url + "/workbench")
        page.locator("#assets-next").click()
        expect(page.locator("#asset-page")).to_contain_text("Page 2")
        page.locator("#inventory-query").fill("Support")
        page.locator("#inventory-type").select_option("model")
        page.locator("#inventory-environment").select_option("production")
        page.locator('#inventory-filters button[type="submit"]').click()
        expect(page.locator("#asset-rows tr")).to_have_count(1)
        expect(page.locator("#asset-rows")).to_contain_text(expected["name"])
        expect(page.locator("#asset-page")).to_contain_text("Page 1")
        page.locator("#inventory-query").fill("no match")
        page.locator('#inventory-filters button[type="submit"]').click()
        expect(page.locator("#asset-state")).to_contain_text("No assets match")
        page.locator("#reset-inventory-filters").click()
        expect(page.locator("#asset-rows tr")).to_have_count(10)

    def test_pagination_text_safety_tag_preservation_retry_and_mobile_layout(self):
        page = self.page
        hostile = '<img src=x onerror="window.xssFlag=1">'
        first_asset = None
        for index in range(12):
            asset = self.json_request("POST", "/assets", data={
                "name": hostile if index == 0 else f"Synthetic agent {index}",
                "asset_type": "agent", "owner": "Demo team", "tags": ["a,b"],
            })
            if first_asset is None:
                first_asset = asset
            self.json_request("POST", f"/assets/{asset['id']}/scans")
        page.goto(self.url + "/workbench")
        expect(page.locator("#asset-rows tr")).to_have_count(10)
        expect(page.locator("#scan-rows tr")).to_have_count(10)
        expect(page.locator("#asset-rows")).to_contain_text(hostile)
        expect(page.locator("#asset-rows img")).to_have_count(0)
        self.assertFalse(page.evaluate("Boolean(window.xssFlag)"))
        page.locator("#assets-next").click()
        expect(page.locator("#asset-rows tr")).to_have_count(2)
        expect(page.locator("#assets-next")).to_be_disabled()
        page.locator("#scans-next").click()
        expect(page.locator("#scan-rows tr")).to_have_count(2)
        page.locator("#assets-prev").click()
        expect(page.locator("#asset-rows tr")).to_have_count(10)
        page.locator("#asset-rows button").first.click()
        expect(page.locator("#selected-name")).to_have_text(hostile)
        page.locator("#edit-asset").click()
        page.locator("#asset-owner").fill("Updated demo team")
        page.locator("#save-asset").click()
        expect(page.locator("#notice")).to_contain_text("Asset updated")
        self.assertEqual(self.json_request("GET", f"/assets/{first_asset['id']}")["tags"], ["a,b"])

        pattern = "**/assets?*"
        page.route(pattern, lambda route: route.fulfill(status=503, json={"detail": "Synthetic inventory outage"}))
        page.locator("#refresh-assets").click()
        expect(page.locator("#notice")).to_contain_text("Synthetic inventory outage")
        expect(page.locator("#asset-rows tr")).to_have_count(0)
        page.unroute(pattern)
        page.locator("#refresh-assets").click()
        expect(page.locator("#asset-rows tr")).to_have_count(10)
        expect(page.locator("#notice")).to_be_hidden()
        page.set_viewport_size({"width": 390, "height": 844})
        self.assertFalse(page.evaluate("document.body.scrollWidth > innerWidth"))
        expect(page.locator("#refresh-assets")).to_be_visible()


if __name__ == "__main__":
    unittest.main(verbosity=2)
