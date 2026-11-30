# Reproducible synthetic demo

`python -m app.demo --output-dir demo-output` creates an isolated local dataset
without a running server, model credentials, or endpoint requests. Three assets
cover the model, endpoint, and agent types. Their observations demonstrate all
unknown controls, four passing declarations with known-empty permissions, and
four failed declarations with evidence and remediation.

```mermaid
flowchart TD
    Corpus["Validated versioned synthetic cases"] --> New{"New output directory?"}
    New -->|"No"| Refuse["Exit without overwriting existing files"]
    New -->|"Yes"| DB["Fresh SQLite inventory"]
    DB --> Scan["Shared snapshot and configuration rules"]
    Scan --> Baseline{"Matches expected scenario outcomes?"}
    Baseline -->|"No"| Incomplete["Fail; retain incomplete marker"]
    Baseline -->|"Yes"| Reports["Saved JSON and Markdown reports"]
    Reports --> Lab["Separate toy evaluation results"]
    Lab --> Manifest["Write manifest and remove incomplete marker"]
    DB --> Dashboard["Start API with this database to explore the same observations"]
```

The command writes `inventory.sqlite3`, six files under `reports/`, separate
`evaluations.json`, and `manifest.json`. The manifest relates scenario keys to
asset/scan UUIDs, result counts, and relative output paths. Reports come from the
same saved scans exposed through the API. The command explicitly selects its own
database, ignoring `AI_SPM_DB_PATH`; it does not merge or reset an existing store.

An existing output directory, including an empty directory, is rejected. Choose
a new directory for another run. A failed or interrupted run retains its output
with `.incomplete`; a complete run has a manifest and no incomplete marker.
Scenario outcomes are repeatable, while fresh UUIDs and observation timestamps
are expected to differ. An individual saved scan still has stable report bytes.

To browse the results on macOS/Linux:

```bash
python -m app.demo --output-dir demo-output
AI_SPM_DB_PATH=demo-output/inventory.sqlite3 \
  python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open <http://127.0.0.1:8000/> and inspect each saved observation. Editing or deleting
an inventory asset retains the original saved report. On PowerShell, set
`$env:AI_SPM_DB_PATH = 'demo-output/inventory.sqlite3'` before the server command.

All inventory URLs use the reserved `example.invalid` domain. Configuration
passes establish only the declaration baseline; no real model is tested. The
toy simulator results are separate from those asset observations.
