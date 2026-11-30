"""A repeatable demo shares real persisted observations with the API and exports."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.demo import DemoCorpus, generate_demo, load_corpus
from app.inventory import InventoryStore
from app.main import create_app

ROOT = Path(__file__).resolve().parents[1]


class DemoTests(unittest.TestCase):
    def test_demo_reports_match_persistent_scans_and_api_downloads(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "demo"
            manifest = generate_demo(output)
            self.assertFalse((output / ".incomplete").exists())
            self.assertEqual(json.loads((output / "manifest.json").read_text()), manifest)
            with TestClient(create_app(output / manifest["database"])) as client:
                self.assertEqual(len(client.get("/assets").json()), 3)
                self.assertEqual(len(client.get("/scans").json()), 3)
                totals = []
                for case in manifest["scenarios"]:
                    scan = client.get(f"/scans/{case['scan_id']}").json()
                    self.assertEqual(scan["asset_id"], case["asset_id"])
                    self.assertEqual(scan["evaluation"]["summary"], case["summary"])
                    self.assertEqual(len(scan["findings"]), case["finding_count"])
                    totals.append(case["summary"])
                    for format, report_path in case["reports"].items():
                        response = client.get(f"/scans/{case['scan_id']}/report", params={"format": format})
                        self.assertEqual(response.status_code, 200)
                        self.assertEqual(response.content, (output / report_path).read_bytes())
                self.assertEqual(totals, [
                    {"passed": 0, "failed": 0, "unknown": 4},
                    {"passed": 4, "failed": 0, "unknown": 0},
                    {"passed": 0, "failed": 4, "unknown": 0},
                ])
            restarted = InventoryStore(output / manifest["database"])
            restarted.initialize()
            self.assertEqual(len(restarted.list_scans()), 3)
            self.assertEqual(len(restarted.get_scan(UUID(manifest["scenarios"][2]["scan_id"])).findings), 4)
            evaluations = json.loads((output / manifest["evaluations"]).read_text())
            self.assertEqual(len(evaluations["results"]), 12)
            self.assertEqual(evaluations["summary"]["guarded"]["violations"], 0)
            self.assertEqual(evaluations["summary"]["vulnerable"]["violations"], 4)

    def test_existing_output_and_unrelated_database_are_never_modified(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            existing = root / "existing"
            existing.mkdir()
            sentinel = existing / "inventory.sqlite3"
            sentinel.write_bytes(b"preserve this unrelated file")
            with self.assertRaises(FileExistsError):
                generate_demo(existing)
            self.assertEqual(sentinel.read_bytes(), b"preserve this unrelated file")
            with patch.dict(os.environ, {"AI_SPM_DB_PATH": str(sentinel)}):
                generate_demo(root / "fresh")
            self.assertEqual(sentinel.read_bytes(), b"preserve this unrelated file")

    def test_separate_runs_have_same_outcomes_and_independent_observations(self):
        with tempfile.TemporaryDirectory() as temporary:
            first = generate_demo(Path(temporary) / "first")
            second = generate_demo(Path(temporary) / "second")
            self.assertEqual([s["summary"] for s in first["scenarios"]], [s["summary"] for s in second["scenarios"]])
            self.assertTrue({s["scan_id"] for s in first["scenarios"]}.isdisjoint(s["scan_id"] for s in second["scenarios"]))

    def test_corpus_rejects_duplicate_or_path_traversing_scenario_keys(self):
        payload = load_corpus().model_dump(mode="json")
        payload["cases"][1]["key"] = payload["cases"][0]["key"]
        with self.assertRaises(ValidationError):
            DemoCorpus.model_validate(payload)
        payload["cases"][1]["key"] = "../report"
        with self.assertRaises(ValidationError):
            DemoCorpus.model_validate(payload)

    def test_failed_generation_is_marked_incomplete_without_success_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "demo"
            with patch("app.demo.render_json", side_effect=OSError("Synthetic disk failure")):
                with self.assertRaises(OSError):
                    generate_demo(output)
            self.assertTrue((output / ".incomplete").exists())
            self.assertFalse((output / "manifest.json").exists())

    def test_cli_creates_a_demo_then_refuses_to_overwrite_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "output with spaces"
            command = [sys.executable, "-m", "app.demo", "--output-dir", str(output)]
            first = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=20)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(len(json.loads(first.stdout)["scenarios"]), 3)
            before = (output / "manifest.json").read_bytes()
            second = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=20)
            self.assertEqual(second.returncode, 2)
            self.assertIn("not overwritten", second.stderr)
            self.assertEqual((output / "manifest.json").read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
