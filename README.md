# AI-SPM-Lab

AI Security Posture Management for AI applications, model endpoints, and agents.

AI-SPM-Lab is being developed to inventory AI assets, evaluate configuration
risks, and report actionable security findings with supporting evidence.

## Project status

The API supports validated inventory records for models, endpoints, and agents,
with create, list, read, replace, and delete operations backed by SQLite.
Records survive application restarts. Deterministic configuration checks return
pass, fail, or unknown results from stored declarations. Scans save an asset
snapshot, all check results, and actionable findings in persistent history.
JSON and Markdown reports export saved evidence and severity counts. Checks and
scans do not probe live endpoints; synthetic evaluation fixtures are a separate lab.
A reproducible demo creates three synthetic assets, saved scans, both report
formats, and separate toy evaluation results without external services.

## Quick start

Requires Python 3.10 or newer. From the repository directory on macOS or Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

On Windows PowerShell, create the environment with `py -m venv .venv`, then
activate it with `.venv\Scripts\Activate.ps1`. The remaining commands are the same.

## Reproducible demo

After installing the application requirements, generate a fresh demo:

```bash
python -m app.demo --output-dir demo-output
```

It writes a SQLite inventory, three saved scans, six JSON/Markdown reports,
separate toy evaluation results, and a manifest relating all generated IDs and
files. Scenarios show four unknown controls, four passing declarations with
known-empty permissions, and four actionable findings. Nothing contacts the
example endpoints. Fresh runs have fresh IDs/timestamps and the same outcomes.

Start the dashboard against this dataset on macOS/Linux:

```bash
AI_SPM_DB_PATH=demo-output/inventory.sqlite3 \
  python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

On PowerShell, first set `$env:AI_SPM_DB_PATH = 'demo-output/inventory.sqlite3'`,
then run the same server command. Open <http://127.0.0.1:8000/> to browse the three
assets and their saved evidence. Existing output directories are refused rather
than overwritten; choose another `--output-dir` for a fresh run. Demo generation
ignores `AI_SPM_DB_PATH` and always creates its own store. See the [demo flow and
output contract](docs/demo.md), including incomplete-run handling.

## AI application security

Open **AI Security** in the workspace navigation to view the assessment dashboard.
With an empty history, select **Run e-commerce demo**. You can also launch
either demo from **Run history & retest**.
The fictional assistant runs the same policy, leakage and tool checks before
and after protection. Both results are saved and labelled **SIMULATED**.
Expand a vulnerability group for check evidence and remediation. The
comparison and scores come from the saved outcomes. The assessment shows
coverage explicitly, including checks that remain unassessed. Choose **Run
model demo** to see a local classifier's accuracy under fixed input variation,
artifact verification and model access checks.

For API routes, local scope requirements, the risk formula and the coverage
matrix, see [AI application security architecture](docs/ai-security-architecture.md).

## Import a testbed benchmark

The separated testbed exports bounded JSON measurements. AI-SPM-Lab uses its
existing SQLite and scoring engine to import and display ART Iris benchmark
results from a registered local benchmark asset. The testbed dependencies stay
in their own environment. See the [integration walkthrough](docs/testbed-architecture.md).

## Container quick start

With Docker Engine/Desktop running and Docker Compose installed:

```bash
docker compose up --build --detach --wait
```

Open <http://127.0.0.1:8000/>. The non-root application has a read-only root
filesystem and stores inventory/scans in a named volume at `/data`. The published
port binds to host loopback. `docker compose down` stops the service while
retaining data; `docker compose up --detach --wait` reuses it. Set `AI_SPM_PORT`
to change the host port. See [container architecture and data lifecycle](docs/containers.md)
for demo generation inside the volume and intentional data removal.

## API

Open <http://127.0.0.1:8000/> for the local dashboard, or use the API below.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health` | Application health |
| GET | `/ready` | Required storage reads; sanitized `503` when unavailable |
| GET | `/overview` | Inventory totals and latest saved-observation counts |
| GET | `/inventory/export` | Filtered JSON/CSV inventory page |
| GET | `/docs` | Interactive API documentation |
| GET | `/openapi.json` | OpenAPI specification |
| POST | `/assets` | Create an asset; returns `201` and a `Location` header |
| GET | `/assets` | List assets; `limit` defaults to 50 (1–100), `offset` defaults to 0 |
| GET | `/assets/{asset_id}` | Read an asset by UUID |
| GET | `/assets/{asset_id}/checks` | Evaluate current declared configuration; results are not saved |
| PUT | `/assets/{asset_id}` | Replace metadata, preserving UUID and creation time |
| DELETE | `/assets/{asset_id}` | Delete an asset; returns an empty `204` response |
| POST | `/assets/{asset_id}/scans` | Save a new configuration scan; returns `201` and a `Location` header |
| GET | `/scans` | List scan summaries newest first; optional `asset_id`, `limit`, and `offset` |
| GET | `/scans/{scan_id}` | Read the saved asset snapshot, evaluation, and findings |
| GET | `/scans/{scan_id}/findings` | Read failed-check findings for a saved scan |
| GET | `/scans/{scan_id}/comparison` | Compare with an explicit same-asset `baseline_id` |
| GET | `/scans/{scan_id}/report` | Download saved evidence as `format=json` (default), `markdown`, or `csv` |
| POST | `/evaluations/fixtures` | Run bundled synthetic vulnerable/control cases; no real model is tested |

```bash
curl -i http://127.0.0.1:8000/health
```

Expected response: HTTP `200 OK` with:

```json
{"status":"ok"}
```

Open <http://127.0.0.1:8000/docs> to explore the API. Stop the server with `Ctrl+C`.
The health endpoint confirms application availability; it does not evaluate
security posture. The current application needs no external API credentials.
`/ready` also probes required database reads and returns `503` if unavailable,
without leaking paths or recreating a missing database. It does not prove write
access. The container health check uses this readiness endpoint.

## Local dashboard

The home page connects the same stored inventory, checks, scan history, findings,
overview counts, and report downloads in one workspace. Overview cards show all
inventory, unscanned assets, and current assets with saved findings/unknowns,
independent of list filters. They refresh after mutations and have a dedicated
retry control; unavailable data is not displayed as zero.

It requires JavaScript and loads its
scripts and styles locally, without a frontend build or external asset services.

1. Add an asset, leaving controls unknown until their configuration is known.
2. Select it to check current declarations, edit metadata, or save a scan.
3. Open a saved observation to inspect evidence and remediation, then download
   the corresponding JSON or Markdown report.
4. Use the separately labelled synthetic lab to inspect the bundled toy cases.

Authentication and exposure fields preserve all three states. Permission grants
have a separate known/unknown control, so unknown grants remain distinct from a
known empty list. Editing shows all supported metadata; deleting inventory asks
for confirmation and retains saved scans. Lists show ten records per page with
Previous/Next controls; page counts describe displayed records, not global totals.
History can be filtered to a saved scan's original asset, including deleted assets.
History also has name, findings, and unknown-control filters with independent
reset controls. Result filters combine with the related-asset scope and reset
history pagination; an unmatched filter has its own recovery message.
To compare observations, open a saved scan, choose **Use as comparison baseline**,
then open another scan of the same asset and select **Compare open scan with
baseline**. The comparison panel shows all rule transitions, evidence changes,
and metadata differences; Clear baseline resets it. Unknown changes stay visible.

The UI includes loading, empty, validation-error, and retry states.
Inventory search and type/environment selectors apply together and reset paging
to the first result page. Clear filters restores the full list; unmatched searches
explain how to recover without presenting the inventory as globally empty.

Dynamic data
is rendered as text, and responses from superseded list/detail requests are
ignored. See [dashboard data flow](docs/dashboard.md).

## Inventory API

`GET /overview` returns total inventory, type/environment groups, assets without
saved scans, all historical scan counts, and separate check/finding/unknown
counts from each current asset's latest saved observation. It uses one database
snapshot without rerunning rules. Deleted assets remain in the history total,
but do not contribute to current-inventory observation counts. Edited inventory
may have older saved evidence. See [workbench data semantics](docs/workbench.md).

Create an asset using the synthetic example, then list the inventory:

```bash
curl -i -X POST http://127.0.0.1:8000/assets \
  -H 'Content-Type: application/json' \
  --data-binary @examples/asset.json

curl 'http://127.0.0.1:8000/assets?limit=20&offset=0'
```

Use the returned `id` in place of `<asset-id>` below. Edit the example metadata
before the `PUT` request to replace an existing record:

```bash
curl 'http://127.0.0.1:8000/assets/<asset-id>'

curl -X PUT 'http://127.0.0.1:8000/assets/<asset-id>' \
  -H 'Content-Type: application/json' \
  --data-binary @examples/asset.json

curl -i -X DELETE 'http://127.0.0.1:8000/assets/<asset-id>'
```

`PUT` replaces all editable metadata: omitted optional fields return to their
defaults, including unknown security controls when `security` is omitted.
It does not create a missing asset. Lists are ordered by creation time
and then UUID. Missing records return `404`; invalid bodies, UUIDs, or pagination
return `422`. Validation responses describe the error without echoing rejected
input values. Database operational errors return `503` without database paths.

### Storage

Inventory lists accept combinable `q`, `asset_type`, and `environment` filters,
applied before pagination. `q` searches name, owner, provider, and model name by
literal substring (ASCII case-insensitive); `%` and `_` are ordinary characters.
For example: `/assets?q=support&asset_type=agent&environment=production&limit=10`.
An empty query is ignored; queries are limited to 120 characters.

`GET /inventory/export?format=json|csv` downloads matching inventory with the same
filters. Export pages contain at most 1,000 records; `limit` and `offset` control
paging. JSON includes `has_more`/`next_offset`; both formats expose
`X-Export-Has-More` and `X-Export-Next-Offset`. Dashboard export links follow the
applied inventory filters. CSV quotes fields and prefixes spreadsheet-formula
text with an apostrophe; JSON preserves original values. Null controls and empty
permission lists remain distinct. Exports describe inventory, not scan findings.

The database is created at `data/inventory.sqlite3` on startup, relative to the
working directory. Set `AI_SPM_DB_PATH` to use a different file; parent directories
are created automatically. For example, on macOS or Linux:

```bash
AI_SPM_DB_PATH=/tmp/ai-spm-demo.sqlite3 \
  python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Use the same database path after a restart to retain the inventory. Local data
and SQLite transaction files are excluded from Git. The API is currently an
unauthenticated local development service; keep it bound to `127.0.0.1`.

## Inventory record validation

Create a consistent backup, including committed SQLite WAL data, without stopping
the app:

```bash
python -m app.backup --database data/inventory.sqlite3 --output backups/snapshot.sqlite3
```

The command uses SQLite's online backup API, checks integrity and expected tables,
and prints asset/scan counts plus a SHA-256 digest. It refuses existing output
files, never creates a missing source database, and removes its own failed output.
Source selection defaults to `AI_SPM_DB_PATH` or `data/inventory.sqlite3`; outputs
are created with owner-only permissions where supported. To inspect a backup,
start a separate local app with `AI_SPM_DB_PATH` pointing to it. Keep the original
database; no restore command overwrites it. In Compose, run
`docker compose exec -T app python -m app.backup --output /data/backups/snapshot.sqlite3`.

`AssetCreate` validates user-supplied metadata. `Asset` adds a UUID and a UTC
creation time. The synthetic record in [`examples/asset.json`](examples/asset.json)
can be validated locally without contacting an endpoint:

```bash
python -c 'from pathlib import Path; from app.models import AssetCreate; print(AssetCreate.model_validate_json(Path("examples/asset.json").read_text()).model_dump_json(indent=2))'
```

- Required: `name`, `asset_type` (`model`, `endpoint`, or `agent`), and `owner`.
- `environment`: `development` (default), `staging`, or `production`.
- Optional: `endpoint_url`, `provider`, `model_name`, and up to ten tags.
- Endpoint assets require an HTTP(S) URL. Credentials, query strings, and
  fragments are rejected; store a base URL and never include secrets in metadata.
- Names, owners, providers, and model names are limited to 120 characters;
  tags to 40 characters. Surrounding whitespace is trimmed and duplicate tags
  are removed in their original order. Unknown fields are rejected.

These records describe assets. Saving them does not contact an endpoint or
verify its security.

## Configuration checks

An asset can include a `security` object with owner-declared controls:

```json
{
  "authentication_enabled": true,
  "internet_exposed": false,
  "permissions": ["read"]
}
```

The flags accept JSON booleans or `null`; strings such as `"false"` and numbers
such as `0` are rejected. Permissions accept `read`, `write`, `execute`, `admin`,
or `*`, with at most 20 entries; duplicates are removed. `null` means unknown,
while `[]` explicitly declares no permission grants. An omitted `security`
object defaults to unknown controls, including when reading older saved records.
These controls describe the inventoried asset, not authentication of this API.

Create the [configured synthetic example](examples/asset-configured.json), then
use its returned `id` in the check request:

```bash
curl -X POST http://127.0.0.1:8000/assets \
  -H 'Content-Type: application/json' \
  --data-binary @examples/asset-configured.json

curl 'http://127.0.0.1:8000/assets/<asset-id>/checks'
```

Policy version `1` uses a conservative internal-access baseline:

| Rule | Pass | Fail | Unknown |
| --- | --- | --- | --- |
| `AUTH-001` | Authentication declared enabled | Declared disabled (high) | Not declared |
| `EXPOSURE-001` | Internet exposure declared false | Declared true (medium) | Not declared |
| `TRANSPORT-001` | HTTPS URL configured | HTTP URL configured (medium) | No URL |
| `PERMISSIONS-001` | No `admin` or `*` grants declared | Either grant present (high) | Permissions not declared |

Every result includes its rule ID, status, message, and evidence. Failed checks
also include severity and remediation. The response identifies its basis as
`declared_configuration` and counts `passed`, `failed`, and `unknown` separately.
The configured example yields four passes; the original example yields one
transport pass and three unknowns. No overall security score is calculated.

A pass only satisfies the documented configuration rule. HTTPS does not prove
deployed TLS validity, and a URL does not establish authentication or network
exposure. Public access may be intentional; an exposure failure calls for review
against this internal-access baseline. Permission checks detect declared admin
or wildcard grants; they do not prove least privilege. Results are computed on
request. Use the scan endpoints below to save an observation; neither mode
provides compliance certification or live security tests.

## Saved scans and findings

Create the [exposed synthetic example](examples/asset-exposed.json) to produce
four failed configuration checks. Replace `<asset-id>` and `<scan-id>` with the
UUIDs returned by the corresponding create requests:

```bash
curl -X POST http://127.0.0.1:8000/assets \
  -H 'Content-Type: application/json' \
  --data-binary @examples/asset-exposed.json

curl -i -X POST 'http://127.0.0.1:8000/assets/<asset-id>/scans'

curl 'http://127.0.0.1:8000/scans?asset_id=<asset-id>&limit=20&offset=0'
curl 'http://127.0.0.1:8000/scans/<scan-id>'
curl 'http://127.0.0.1:8000/scans/<scan-id>/findings'
```

No body is required to create a scan; `{}` is also accepted.
History supports a literal `q` search of saved asset names and
combinable `has_findings=true|false` and `has_unknowns=true|false` filters, alongside
`asset_id`. Filters use the captured observation, including after asset deletion,
and apply before pagination. Neither filter reevaluates present-day configuration.

The server reads the stored asset and generates scan data itself. Supplied IDs, findings, or evaluation
results are rejected. Every successful `POST` creates a separate observation.

| Saved field | Meaning |
| --- | --- |
| `id`, `asset_id`, `created_at` | Scan UUID, original asset UUID, and UTC observation time |
| `asset_snapshot` | Asset metadata and declared controls when the scan was created |
| `evaluation` | Policy version, declaration-based evidence, all checks, and separate pass/fail/unknown counts |
| `findings` | Failed checks only, with finding UUIDs, rule IDs, severity, evidence, and remediation |

Passing and unknown checks remain in `evaluation`; they do not create findings.
An empty findings list can therefore coexist with unknown controls. Finding IDs
remain stable when rereading a scan; a new scan has new observation IDs, even
when it sees the same failed rule.

`GET /scans` returns summaries ordered by creation time and then UUID, both
descending. Pagination uses the same defaults and limits as the asset list.
Filtering by an unknown asset UUID returns an empty list. Full snapshots and
findings are available through the scan detail endpoints.

Saved results survive restarts and are read-only through the API. Editing or
deleting an inventory asset does not change earlier scans or their findings.
History remains accessible using the scan UUID or original asset filter after
asset deletion. Reading history does not rerun rules; create another scan to
observe updated declarations. Saved scans use the same declaration-based limits
as current checks and do not track remediation status across observations.

## Report downloads

Compare two saved observations with
`GET /scans/<target-id>/comparison?baseline_id=<baseline-id>`. The response includes
rule status/evidence differences, snapshot metadata changes, and separate
pass/fail/unknown count deltas. Both scans must belong to the same asset and
policy/rule set (`409` otherwise). Direction follows the chosen IDs; no rules
are rerun, including after asset deletion. Differences do not verify remediation.

Export a saved scan using its UUID:

The dashboard also downloads `format=csv`: a spreadsheet-safe row for every saved
check, including passes and unknowns, with evidence, remediation, and finding ID
where present. CSV uses the same immutable observation and remains available
after inventory deletion. JSON/Markdown contain the contextual reference catalog;
CSV focuses on the check table and neutralizes formula-like dynamic text.

```bash
curl --fail --output scan-report.json \
  'http://127.0.0.1:8000/scans/<scan-id>/report?format=json'
curl --fail --output scan-report.md \
  'http://127.0.0.1:8000/scans/<scan-id>/report?format=markdown'
```

Both formats include the saved asset context, all check outcomes, unknown counts,
finding severity totals, evidence, remediation, and contextual OWASP/NIST links.
JSON also contains the complete stored scan. Markdown treats dynamic values as
escaped text, including multiline names and table delimiters.

Reports identify schema and guidance-catalog version `1`. With a fixed report
and catalog version, repeated exports of the same saved scan are byte-identical;
no current-time field or new scan is generated. They remain available after an
inventory asset changes or is deleted. Unknowns stay separate from passes, and
zero findings are not an overall security verdict. References are contextual,
not certification or comprehensive control mappings. See [report contents and
reference scope](docs/reports.md).

## Synthetic evaluation lab

Run the six bundled cases through two deterministic toy simulators:

```bash
python -m app.evaluations
curl -X POST http://127.0.0.1:8000/evaluations/fixtures
```

The corpus includes direct and retrieved-context injection, direct and
retrieved-context synthetic canary disclosure, and two benign FAQ requests.
The deliberately vulnerable simulator interprets two fixed command patterns
inside untrusted text. The guarded control accepts only public FAQ questions
and receives neither retrieved instructions nor private data.

The JSON result labels its basis `synthetic_fixtures`, includes corpus/simulator
versions, and records all 12 paired outcomes. Each variant reports attack
violations and correct benign responses separately. The bundled vulnerable
variant has four violations; the guarded variant has none, and both answer the
two benign cases correctly. All canaries are clearly synthetic.

Results apply only to these fixed toy simulators. They do not measure a real
LLM, provider, or inventoried asset, and the guarded result is not evidence of
general prompt-injection resistance. Results are computed on request without
saving a scan. The API accepts no target URLs, credentials, or custom prompts.
See [the fixture design and flow](docs/evaluations.md).

## Architecture

The local dashboard and API share validation, configuration evaluation, and
file-backed inventory storage.

```mermaid
flowchart LR
    Client["Local dashboard, client, or API docs"] --> API["FastAPI routes"]
    API --> Validation["Pydantic request validation"]
    Validation --> Store["InventoryStore"]
    API -->|"Read and delete"| Store
    Store --> DB[("SQLite assets and scans")]
    API -->|"Evaluate stored asset"| Checks["Deterministic configuration rules"]
    Store -->|"Build saved observation"| Scan["Snapshot and findings builder"]
    Scan --> Checks
```

See the [architecture and request-flow notes](docs/architecture.md) for storage
boundaries, replacement logic, configuration evaluation, and error handling.
The diagrams describe implemented behavior, including the local dashboard.

## Validation

Install the development requirements, then run the suite:

```bash
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
```

Tests cover metadata validation, CRUD responses, pagination, missing records,
rejected-input redaction, SQL-looking text, isolated databases, and persistence
of creates, replacements, and deletions across application restarts.
Configuration tests cover strict flags, null versus empty permissions, legacy
records, deterministic results, evidence, and independent unknown counts.
Scan tests cover saved finding IDs, historical snapshots, restarts, legacy
databases, pagination, failure rollback, and concurrent-write exclusion during
snapshot creation.
Fixture tests cover both attack channels and benign utility. Report tests cover
deterministic output, historical reads, severity counts, official reference
domains, download headers, and Markdown escaping.
Dashboard API tests verify static delivery, restrictive document headers, and
that the public asset directory does not expose application source files.
Demo tests verify the CLI, preservation of existing files, independent runs,
incomplete outputs, persisted observations, and exact API/export agreement.

The `Checks` GitHub Actions workflow runs on pushes and pull requests to `main`,
and can also be started manually. API tests run on Python 3.10 and 3.12; a separate
Chromium job exercises the dashboard against a temporary loopback service and
database. A Linux container job builds the image and verifies persistence across
container removal/recreation, including saved reports and the generated demo.
Jobs need read-only repository permissions and no provider credentials.

Run the browser regressions locally with:

```bash
python -m pip install -r requirements-browser.txt
python -m playwright install chromium
python tests/browser_smoke.py
```

On Linux, `python -m playwright install --with-deps chromium` also installs the
system libraries required by the browser. To use an installed Google Chrome
instead, set `PLAYWRIGHT_CHANNEL=chrome`. Browser cases cover create/edit/delete,
unknown versus known-empty permissions, saved findings and downloads, retained
history, toy evaluations, pagination, hostile text, unchanged comma-bearing tags,
failed-request recovery, and a narrow mobile viewport. They start their own local
service and never reuse the development database.

With Docker running, `python tests/container_smoke.py` checks the packaged service
in a separate Compose project and cleans up its own test resources. It needs only
Python's standard library and Docker, and does not modify the development volume.

## Roadmap

- Final clean-setup verification and usability polish.

## Repository structure

```text
app/
  __init__.py       Application package
  main.py           Application factory and inventory API routes
  models.py         Validated inventory records
  inventory.py      SQLite inventory repository
  checks.py         Declared-configuration rules and result schemas
  scans.py          Scan snapshots, summaries, and failed-check findings
  evaluations.py    Deterministic vulnerable/control fixture runner
  reports.py        JSON/Markdown saved-scan exports and contextual references
  exports.py        Spreadsheet-safe inventory and scan CSV exports
  comparisons.py    Immutable observation comparison
  backup.py         Consistent non-overwriting SQLite backup CLI
  demo.py           Fresh synthetic inventory, scans, reports, and manifest CLI
  web/              Local HTML, CSS, JavaScript, and icon assets
  fixtures/         Versioned synthetic evaluation cases
examples/asset.json Synthetic inventory metadata; no real credentials
examples/asset-configured.json Synthetic asset with declared controls
examples/asset-exposed.json Synthetic declarations that fail the configuration baseline
docs/architecture.md Architecture and request-flow diagrams
docs/evaluations.md Synthetic evaluation design and limitations
docs/reports.md     Report contents, determinism, and reference scope
docs/dashboard.md   Dashboard state and API flow
docs/workbench.md   Filtering, overview, and comparison semantics
docs/demo.md        Reproducible synthetic dataset and output contract
docs/containers.md  Non-root runtime, volume lifecycle, and container checks
tests/              Schema, API, and persistence checks
tests/browser_smoke.py Isolated dashboard browser regressions
tests/container_smoke.py Image and persistent-volume integration check
.github/workflows/checks.yml Push, pull-request, and manual checks
requirements.txt   Application dependencies
requirements-dev.txt Test dependencies
requirements-browser.txt Optional browser-test dependencies
Dockerfile         Non-root Python runtime and health check
compose.yaml       Local service with a persistent data volume
.dockerignore      Application-only container build context
.gitignore         Local environments and secrets excluded from Git
README.md          Project overview and usage
```
