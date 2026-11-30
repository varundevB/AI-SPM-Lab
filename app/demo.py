"""Create a fresh synthetic inventory, saved reports, and toy lab results offline."""

import argparse
import json
import sqlite3
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.checks import CheckSummary
from app.evaluations import evaluate_fixtures
from app.inventory import InventoryStore
from app.models import AssetCreate
from app.reports import render_json, render_markdown


class DemoCase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,47}$")]
    asset: AssetCreate
    expected_summary: CheckSummary


class DemoCorpus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1"]
    cases: list[DemoCase] = Field(min_length=1)

    @model_validator(mode="after")
    def unique_keys(self) -> "DemoCorpus":
        keys = [case.key for case in self.cases]
        if len(keys) != len(set(keys)):
            raise ValueError("Demo scenario keys must be unique")
        return self


def load_corpus() -> DemoCorpus:
    return DemoCorpus.model_validate_json(
        Path(__file__).with_name("fixtures").joinpath("demo-assets.json").read_text(encoding="utf-8")
    )


def write_json(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def generate_demo(output_directory: str | Path) -> dict:
    """Refuse existing destinations and publish the completion manifest last.

    A failed run retains its incomplete directory for inspection. Existing data
    and AI_SPM_DB_PATH are never used, reset, or merged by this command.
    """
    corpus = load_corpus()
    directory = Path(output_directory).expanduser().absolute()
    directory.mkdir(parents=True, exist_ok=False)
    marker = directory / ".incomplete"
    marker.write_text("Demo generation has not completed.\n", encoding="utf-8")
    reports = directory / "reports"
    reports.mkdir()
    store = InventoryStore(directory / "inventory.sqlite3")
    store.initialize()
    scenarios = []
    for case in corpus.cases:
        asset = store.create(case.asset)
        scan = store.create_scan(asset.id)
        if scan is None or scan.evaluation.summary != case.expected_summary:
            raise ValueError(f"Demo scenario {case.key} no longer matches its documented baseline")
        json_path = f"reports/{case.key}.json"
        markdown_path = f"reports/{case.key}.md"
        (directory / json_path).write_text(render_json(scan), encoding="utf-8")
        (directory / markdown_path).write_text(render_markdown(scan), encoding="utf-8")
        scenarios.append({
            "key": case.key, "asset_id": str(asset.id), "scan_id": str(scan.id),
            "summary": scan.evaluation.summary.model_dump(), "finding_count": len(scan.findings),
            "reports": {"json": json_path, "markdown": markdown_path},
        })
    write_json(directory / "evaluations.json", evaluate_fixtures())
    manifest = {
        "schema_version": "1", "kind": "synthetic_demo", "corpus_version": corpus.schema_version,
        "database": "inventory.sqlite3", "evaluations": "evaluations.json", "scenarios": scenarios,
        "limitations": [
            "Scans evaluate stored declarations, not live endpoints or real models.",
            "Toy evaluations apply only to bundled simulators and remain separate from asset scans.",
            "Fresh runs have new observation IDs and timestamps; scenario outcomes are reproducible.",
        ],
    }
    write_json(directory / "manifest.json", manifest)
    marker.unlink()
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=Path("demo-output"), help="New output directory (default: demo-output)")
    arguments = parser.parse_args(argv)
    try:
        manifest = generate_demo(arguments.output_dir)
    except FileExistsError:
        parser.exit(2, "Output directory already exists. Choose a new --output-dir; existing data was not overwritten.\n")
    except (OSError, ValueError, sqlite3.Error):
        parser.exit(1, "Demo generation failed. Inspect the incomplete output directory or choose a new --output-dir.\n")
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
