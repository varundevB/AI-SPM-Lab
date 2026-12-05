# Phase 2 cloud operation

Phase 2 adds evidence imports for AgentDojo, isolated pip-audit manifests and
SHA-256 artifact fixtures. Product contract, scoring and limitations are in
[External evidence and scoring](contracts/external-evidence-v1.md). The existing
Caddy, app, SQLite and no-network ART containers retain their original boundary.

## Isolated execution

Benchmark tools run only on demand in `/srv/ai-spm/phase2/AI-SPM-Testbed` on the
existing EC2 host. They are not application routes, always-on workers or public
listeners. Provider inference is executed remotely; no model weights are
installed. The product database and live Compose containers are not mounted in
this checkout.

- `.venv-agentdojo` uses the 72-package, hash-locked `requirements-agentdojo.txt`
  and official AgentDojo 0.1.35 (`a75aba7631d3ca5fb7ab938965c97ead2f9ff84b`).
- `.venv-supplychain` uses `requirements-supplychain.txt`; audited fixture
  packages are read from manifests and never installed.
- The provider key is a mode-0600 file in `/srv/ai-spm/phase2/secrets/`, outside
  both source checkouts. Only its path is passed to the bounded runner. Evidence
  never includes it.
- Run one scenario at a time with explicit request, token and timeout budgets.
  The acceptance run used `--max-requests 40 --max-total-tokens 50000
  --timeout 600 --request-timeout 60`.
- Vulnerable benchmark suites are data-driven official scenarios. They expose
  no ports, instance metadata, host credential directories or Docker sockets.

Raw observation evidence is downloaded only to the testbed's gitignored
`results/` directory. Reports contain counts, identifiers and measurements, not
prompts, model responses or secrets. They are operator-supplied and not
cryptographically authenticated; retain the actual observation files when
provenance review is required.

## Import

Register an explicitly authorised development benchmark asset through the
authenticated product API. Import the JSON through
`POST /ai-security/assets/{asset_id}/evidence-assessments`. Do not expose the
provider credential in the request: evidence already excludes it. Importing does
not start a model or scanner. AgentDojo requires a managed-API agent with
black-box tool access; artifact imports require a local ML model with declared
artifacts; isolated dependency manifests require a local development asset.

The dependency report produces one assessment. The artifact report produces an
original PASS assessment and a modified FAIL assessment. Repeating identical
evidence returns the existing records. Conflicting evidence with the same run ID
is rejected. Configuration scans and the original ART spool remain separate.

## Deploy and rollback

The Phase 2 app build is the only service replacement. The approved app commit
is `c428b28ca2d3f1304eea2ac074b08afe056ec276` in the product repository. No new
infrastructure, product schema migration, external product runtime dependency,
Caddy replacement or ART image rebuild is required. Phase 2 documentation and
deployment-script corrections after that commit do not require rebuilding the
app.

Before replacement, export SQLite and tag the current image. The acceptance
checkpoint was:

```text
pre-phase2 backup:  /srv/ai-spm/backups/pre-phase2-20261205T202749Z.sqlite3
rollback image:     ai-spm-lab:rollback-pre-phase2-65ad3ee
original app commit: 65ad3ee8e614956d0587e48f7642e45f0b181cde
```

The backup is present both on EC2 and off-instance before any version change.
To roll the app back, run these commands on the instance from the Compose
project directory:

```bash
docker tag ai-spm-lab:rollback-pre-phase2-65ad3ee ai-spm-lab:cloud
git -C /srv/ai-spm/AI-SPM-Lab checkout --detach 65ad3ee8e614956d0587e48f7642e45f0b181cde
docker compose up --no-deps --no-build --detach --wait app
```

Keep the later SQLite database unless the owner explicitly approves restoring
an older snapshot. The old app ignores unknown Phase 2 records rather than
modifying their schema, but features introduced by the new records are not
expected to render in the old app. Do not delete volumes during rollback.
Re-run authenticated health, dashboard and saved-assessment checks afterward.

Pause and teardown continue to use `deploy/cloud/aws.sh` as documented in the
cloud runbook. The staging key should be removed or revoked when the benchmark
tools are no longer authorised, without placing it in logs or an export.
