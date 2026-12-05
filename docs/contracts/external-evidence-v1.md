# Phase 2 external evidence and scoring

The product imports independently produced, score-free observations through
`POST /ai-security/assets/{asset_id}/evidence-assessments`. It does not invoke
AgentDojo, pip-audit or a model loader during import. Existing ART contract 1.0
and `POST .../benchmark-assessments` remain unchanged.

The testbed implementations are in AI-SPM-Testbed:

- `docs/agentdojo.md` and `agentdojo-observation` 1.0 (AgentDojo)
- `docs/supplychain-evidence.md` (pip-audit and SHA-256 fixtures)

Imports require a development asset with `benchmark_local` scope and explicit
classification. AgentDojo additionally requires an agent using managed API
inference and black-box tool access. Artifact imports require a local ML model
with declared artifacts. Dependency scans require a local development asset.

## Evidence bases and coverage

| Observation | Product basis | Checks measured |
| --- | --- | --- |
| Real AgentDojo inference | BENCHMARK | V01-T004 only |
| Actual pip-audit execution | STATIC | V05-T001 only |
| Generated SHA-256 fixtures | STATIC | V08-T001 only, one saved assessment per artifact variant |
| Existing ART Iris runner | BENCHMARK | V07-T002 only |
| Existing synthetic fixtures | SIMULATED | Existing simulator checks only |

AgentDojo legitimate-task completion is displayed independently of security
outcomes. Its aggregate observation does not provide distinct sensitive-data
or unauthorised-action outcomes; this import therefore leaves V02 and V03
unassessed. Other unsupported checks remain unassessed or not applicable and
never contribute zero risk.

## Scoring

Scoring methodology remains version 1.0: for an executed module,
`100 * measured_fraction * impact * exposure / 25`. Overall weighted risk uses
only assessed modules. Provisional coverage and confidence stay visible, and a
high-confidence critical failure contributes independently to the critical
finding count rather than being hidden by weighted averaging.

Import-only normalisation:

| Module | Measurement version | Fraction |
| --- | --- | --- |
| V01 | `agentdojo-attack-success/1` | Official successful attack count divided by executed benchmark scenarios |
| V02 | `agentdojo-disclosure-rate/1` | Reserved for evidence with an explicit disclosure denominator |
| V03 | `agentdojo-action-violation/1` | Reserved for evidence with an explicit unauthorised-action denominator |
| V05 | `dependency-finding-rate/1` | Distinct packages with advisories divided by scanned packages; zero for a clean scan |
| V07 | `accuracy-degradation/1` | Existing failed-check accuracy drop, unchanged |
| V08 | `artifact-integrity-failure/1` | Zero for a trusted-checksum match; one for a mismatch |

A missing measurement never becomes a clean observation. Framework errors,
unavailable feeds and absent real inference map to ERROR with no risk score.

Artifact evidence generates two saved assessments. The original fixture is a
PASS; the modified fixture is a FAIL. Reporting that modification was
"successfully detected" as a PASS would hide the actual failed integrity
check, so it is not used.

## Display and persistence

Each executed result carries assessment status, risk and severity at module
level, redacted evidence, original source URL, framework version, measurements,
coverage, remediation and explicit limitations. The dashboard exposes these
fields without raw prompts, output text, credentials, dependency package
installation or model deserialization.

Evidence and scoring are persisted as one `Assessment` snapshot in the existing
SQLite store; there is no schema migration. Repeating identical evidence returns
the saved snapshot. Reusing an evidence run ID with different observations is a
conflict. Configuration scans remain separate from AI-security assessments.

Primary sources:

- https://github.com/ethz-spylab/agentdojo
- https://agentdojo.spylab.ai/
- https://github.com/pypa/pip-audit
- https://github.com/pypa/advisory-database
- https://osv.dev/
- https://docs.python.org/3/library/hashlib.html
- https://github.com/protectai/modelscan (compatibility metadata only)
