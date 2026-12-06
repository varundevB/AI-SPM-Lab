"""Build and recreate an isolated Compose application to verify durable evidence.

Run explicitly with a running Docker engine. This script owns a uniquely named
project, image, network, and volume; its cleanup removes only those resources.
"""

import json
import os
import subprocess
import unittest
from pathlib import Path
from urllib.request import Request, urlopen
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]


class ContainerSmokeTests(unittest.TestCase):
    def setUp(self):
        self.project = "aispm-smoke-" + uuid4().hex[:12]
        self.image = self.project + ":test"
        self.environment = {
            **os.environ, "AI_SPM_PORT": "0", "AI_SPM_IMAGE": self.image,
            "AI_SPM_DB_PATH": "/data/inventory.sqlite3",
        }
        self.addCleanup(self.cleanup)

    def compose(self, *arguments, check=True):
        result = subprocess.run(
            ["docker", "compose", "--project-name", self.project, "--file", str(ROOT / "compose.yaml"), *arguments],
            cwd=ROOT, env=self.environment, capture_output=True, text=True, timeout=600,
        )
        if check and result.returncode:
            self.fail(f"Compose {' '.join(arguments)} failed:\n{result.stdout}\n{result.stderr}")
        return result

    def cleanup(self):
        self.compose("down", "--volumes", "--remove-orphans", check=False)
        subprocess.run(["docker", "image", "rm", self.image], capture_output=True, timeout=60)

    def application_url(self):
        address = self.compose("port", "app", "8000").stdout.strip()
        self.assertTrue(address.startswith("127.0.0.1:"), address)
        return "http://" + address

    def request(self, method, path, data=None):
        body = None if data is None else json.dumps(data).encode()
        request = Request(self.url + path, data=body, method=method, headers={"Content-Type": "application/json"})
        with urlopen(request, timeout=10) as response:
            return response.read()

    def test_nonroot_service_preserves_assets_scans_and_reports_after_recreation(self):
        self.compose("up", "--build", "--detach", "--wait", "--wait-timeout", "120")
        self.url = self.application_url()
        self.assertEqual(self.compose("exec", "-T", "app", "id", "-u").stdout.strip(), "10001")
        self.assertEqual(self.compose("exec", "-T", "app", "id", "-g").stdout.strip(), "10001")
        invalid_permissions = self.compose(
            "exec", "-T", "app", "find", "/app/app", "/usr/local/bin/uvicorn",
            "(", "!", "-uid", "0", "-o", "!", "-gid", "0", "-o", "-perm", "/022", ")",
            "-print", "-quit",
        ).stdout.strip()
        self.assertEqual(invalid_permissions, "")
        self.compose("exec", "-T", "app", "test", "!", "-e", "/app/requirements.txt")
        data_stat = self.compose("exec", "-T", "app", "stat", "-c", "%u:%g %a", "/data").stdout.strip()
        self.assertEqual(data_stat, "10001:10001 700")
        self.assertEqual(json.loads(self.request("GET", "/health")), {"status": "ok"})
        self.assertEqual(json.loads(self.request("GET", "/ready")), {"status": "ready", "storage": "readable"})
        self.assertIn(b"Enterprise AI Security", self.request("GET", "/"))
        self.assertIn(b"Your assets. Their evidence.", self.request("GET", "/workbench"))
        self.assertIn(b'"use strict"', self.request("GET", "/static/dashboard.js"))
        self.assertEqual(json.loads(self.request("GET", "/assets")), [])
        asset = json.loads(self.request("POST", "/assets", {
            "name": "Synthetic container agent", "asset_type": "agent", "owner": "Demo team",
            "endpoint_url": "http://example.invalid/agent",
            "security": {"authentication_enabled": False, "internet_exposed": True, "permissions": ["admin"]},
        }))
        scan = json.loads(self.request("POST", f"/assets/{asset['id']}/scans"))
        self.assertEqual(scan["evaluation"]["summary"], {"passed": 0, "failed": 4, "unknown": 0})
        self.assertEqual(len(scan["findings"]), 4)
        report_path = f"/scans/{scan['id']}/report"
        reports = {format: self.request("GET", report_path + "?format=" + format) for format in ("json", "markdown")}

        demo = json.loads(self.compose("exec", "-T", "app", "python", "-m", "app.demo", "--output-dir", "/data/synthetic-demo").stdout)
        self.assertEqual(len(demo["scenarios"]), 3)
        duplicate = self.compose("exec", "-T", "app", "python", "-m", "app.demo", "--output-dir", "/data/synthetic-demo", check=False)
        self.assertEqual(duplicate.returncode, 2)
        self.assertIn("not overwritten", duplicate.stderr)
        backup = json.loads(self.compose("exec", "-T", "app", "python", "-m", "app.backup", "--output", "/data/backups/snapshot.sqlite3").stdout)
        self.assertEqual((backup["assets"], backup["scans"]), (1, 1))

        assessments = []
        for demo_path in ("/ai-security/demo", "/ai-security/demo/model"):
            result = json.loads(self.request("POST", demo_path))
            self.assertTrue(result["comparison"]["matched_coverage"])
            self.assertLess(result["protected"]["score"]["risk"], result["baseline"]["score"]["risk"])
            assessments.extend((result["baseline"], result["protected"]))

        # Remove the container and network, retaining the named volume.
        self.compose("down")
        self.compose("up", "--no-build", "--detach", "--wait", "--wait-timeout", "120")
        self.url = self.application_url()
        self.assertEqual(json.loads(self.request("GET", f"/assets/{asset['id']}")), asset)
        self.assertEqual(json.loads(self.request("GET", f"/scans/{scan['id']}")), scan)
        for format, original in reports.items():
            self.assertEqual(self.request("GET", report_path + "?format=" + format), original)
        self.assertEqual(len(json.loads(self.request("GET", "/ai-security/assessments"))), 4)
        for assessment in assessments:
            self.assertEqual(assessment["evidence"]["basis"], "SIMULATED")
            id = assessment["evidence"]["id"]
            self.assertEqual(json.loads(self.request("GET", f"/ai-security/assessments/{id}")), assessment)
        persisted_demo = json.loads(self.compose("exec", "-T", "app", "python", "-c", "from pathlib import Path; print(Path('/data/synthetic-demo/manifest.json').read_text())").stdout)
        self.assertEqual(persisted_demo, demo)

        # Serve the generated demo database using the documented environment override.
        self.environment["AI_SPM_DB_PATH"] = "/data/synthetic-demo/inventory.sqlite3"
        self.compose("up", "--no-build", "--detach", "--wait", "--wait-timeout", "120")
        self.url = self.application_url()
        self.assertEqual(len(json.loads(self.request("GET", "/assets"))), 3)
        self.assertEqual(len(json.loads(self.request("GET", "/scans"))), 3)
        case = demo["scenarios"][2]
        self.assertEqual(len(json.loads(self.request("GET", f"/scans/{case['scan_id']}/findings"))), 4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
