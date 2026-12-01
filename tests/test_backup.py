"""Live SQLite backups preserve saved evidence and refuse destructive writes."""

import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from app.backup import backup_database
from app.inventory import InventoryStore
from app.models import AssetCreate
from app.reports import render_json


class BackupTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "inventory.sqlite3"
        self.store = InventoryStore(self.source)
        self.store.initialize()
        self.asset = self.store.create(AssetCreate(name="Synthetic backup agent", owner="Team", asset_type="agent"))
        self.scan = self.store.create_scan(self.asset.id)

    def test_backup_copies_committed_wal_state_without_uncommitted_writes(self):
        output = self.root / "backup.sqlite3"
        with sqlite3.connect(self.source) as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("DELETE FROM assets")
            result = backup_database(self.source, output)
            connection.rollback()
        restored = InventoryStore(output)
        self.assertEqual(restored.get(self.asset.id), self.asset)
        self.assertEqual(render_json(restored.get_scan(self.scan.id)), render_json(self.scan))
        self.assertEqual((result["assets"], result["scans"]), (1, 1))
        self.assertEqual(result["sha256"], hashlib.sha256(output.read_bytes()).hexdigest())

    def test_existing_destination_or_source_as_destination_is_unchanged(self):
        output = self.root / "existing.sqlite3"
        output.write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            backup_database(self.source, output)
        self.assertEqual(output.read_bytes(), b"keep")
        before = self.source.read_bytes()
        with self.assertRaises(FileExistsError):
            backup_database(self.source, self.source)
        self.assertEqual(self.source.read_bytes(), before)

    def test_missing_source_and_invalid_schema_leave_no_false_backup(self):
        output = self.root / "backup.sqlite3"
        missing = self.root / "missing.sqlite3"
        with self.assertRaises(FileNotFoundError):
            backup_database(missing, output)
        self.assertFalse(missing.exists())
        self.assertFalse(output.exists())
        unrelated = self.root / "unrelated.sqlite3"
        with sqlite3.connect(unrelated) as connection:
            connection.execute("CREATE TABLE unrelated (id INTEGER)")
        with self.assertRaises(sqlite3.OperationalError):
            backup_database(unrelated, output)
        self.assertFalse(output.exists())

    def test_cli_supports_paths_with_spaces_and_refuses_a_second_write(self):
        output = self.root / "backup folder" / "snapshot.sqlite3"
        command = [sys.executable, "-m", "app.backup", "--database", str(self.source), "--output", str(output)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["scans"], 1)
        result = subprocess.run(command, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 2)
        self.assertIn("Nothing was overwritten", result.stderr)
