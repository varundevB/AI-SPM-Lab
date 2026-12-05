# AI application security architecture

The FastAPI inventory stores validated JSON records in SQLite. Configuration
checks, saved scans, reporting and the original synthetic test lab use their
existing workflows. The application assessment adds a classification object to
inventory records and a separate, additive assessment table in the same SQLite
database. Existing asset JSON loads with inventory-only scope.

`contracts.py` defines check descriptors, observations, redacted results and
runtime events. The registry pairs versioned module descriptors with executors.
The orchestrator uses declared type, feature, scope, mode and adapter capability
to select checks. It runs checks sequentially, with per-check and per-run limits.
Adapters provide structured observations. Results persist only fixed evidence
summaries and structured decisions. Scoring consumes saved results independently
of adapter and module logic.

Codex owns contracts, scoring, storage, API and dashboard. Batch A owns the
registry, orchestrator, local fixture adapter, demo application and tool policy.
Independent QA owns test files. Real application connectivity requires a
separate verified integration and explicit owner authorization.
