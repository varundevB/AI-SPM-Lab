"""Create a consistent SQLite backup without overwriting existing files."""

import argparse
import hashlib
import json
import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path


def backup_database(database: str | Path, output: str | Path) -> dict:
    source = Path(database).expanduser().resolve(strict=True)
    destination = Path(output).expanduser().absolute()
    if not source.is_file():
        raise ValueError("The source must be an existing database file")
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(descriptor)
    try:
        deadline = time.monotonic() + 30

        def progress(_status, _remaining, _total):
            if time.monotonic() > deadline:
                raise TimeoutError("Backup exceeded its time limit")

        with (
            closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as reader,
            closing(sqlite3.connect(destination)) as writer,
        ):
            reader.backup(writer, pages=128, progress=progress, sleep=0.05)
            if writer.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                raise ValueError("Backup integrity check failed")
            assets, scans = writer.execute(
                "SELECT (SELECT count(*) FROM assets), (SELECT count(*) FROM scans)"
            ).fetchone()
        digest = hashlib.sha256()
        with destination.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        return {"output": str(destination), "assets": assets, "scans": scans, "sha256": digest.hexdigest()}
    except BaseException:
        destination.unlink(missing_ok=True)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=Path(os.environ.get("AI_SPM_DB_PATH", "data/inventory.sqlite3")))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = backup_database(args.database, args.output)
    except FileExistsError:
        parser.exit(2, "Backup destination exists; choose a new output file. Nothing was overwritten.\n")
    except (OSError, sqlite3.Error, ValueError, TimeoutError):
        parser.exit(1, "Backup failed. Check source, permissions, free space, and database availability.\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
