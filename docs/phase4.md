# Phase 4 — final bounded release and freeze

Feature development is frozen after this bounded release. No later phase is
started by this document.

## Completed and measured

- **V04-T005**: keyed HMAC-SHA256 RAG provenance. Original PASS; modified bytes
  and modified signature produce distinct FAIL assessments. The synthetic key is
  a local test anchor, not production key management.
- **V07-T003**: official ART `ZooAttack` on the fixed sklearn Iris decision tree
  and 45 held-out rows: baseline 44/45 correct, adversarial 43/45 correct, one
  changed prediction, 44 stable predictions, 2.2222 percentage-point drop.
  The control has no drop. Per the established ART rubric this is PASS / risk
  0.0, not a claim of general robustness or poisoning resistance.
- **V08-T004**: stdlib `pickletools` static callable-purpose inspection. The
  safe literal is PASS and the controlled `GLOBAL os.system` fixture is FAIL.
  Artifacts are never deserialized or executed. ModelScan remains metadata-only.
- **V06**: downstream confidence validation rejects NaN and infinities while
  preserving the previous secure/insecure fixture schema.

All additions use existing evidence, scoring and dashboard paths. Only small
bounded unittest fixtures and CPU experiments were introduced; no external
endpoint, generated commands or untrusted artifact code executes.

## Verification and limits

- Product suite: 176/176 passing.
- Focused testbed Phase 4 suite: 74/74 passing.
- Final worker and fixture verification: 64/64 passing.
- Independent QA: PASS, no blocker at the reviewed phase commit.
- Live V04 provenance, V07 robustness and V08 static opcode checks produced
  their expected saved observations on EC2.
- The last supply job is **partial**, because `pip-audit` returned malformed
  scanner output. That error is retained and is not represented as a clean
  dependency audit. Other artifact observations in that job are complete.

Additional inference was not used: **0 requests and 0 tokens**. Per-agent
coding-token totals are unavailable from the development harness.

Skipped: response-level V02, argument-level V03 and further V01/V05 expansion;
these exceeded the time and inference limits. ART poisoning remains unevaluated
because no reliable lightweight compatible experiment was selected. Broader
ModelScan execution and future phases remain out of scope.

## Deployment and checkpoints

The existing EC2 instance serves the release; Caddy and the original ART image
were preserved. No new AWS infrastructure was provisioned. Idle unified workers
remain services, with no active benchmark child processes after acceptance.

Backup: `/srv/ai-spm/backups/pre-phase4-20261206T002726Z.sqlite3`.
Rollback image: `ai-spm-lab:rollback-pre-phase4-137898b`. Historical records are
retained. Smoke checks use the existing authenticated dashboard and require no
local Docker or model downloads.
