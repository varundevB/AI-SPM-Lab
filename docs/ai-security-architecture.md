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

## Score version 1.0

A valid execution is PASS or FAIL. Coverage is valid executions divided by
planned applicable tests. Applicability excludes only NOT_APPLICABLE.
ERROR and NOT_ASSESSED remain in the denominator. The module failure rate
is FAIL divided by valid executions. With zero valid executions, risk and
failure rate are unavailable.

Module risk is 100 × failure fraction × (impact ÷ 5) × (exposure ÷ 5).
A module can register a versioned measurement function returning a fraction
from 0 to 1. The default uses the observed failure rate. The module uses the
highest impact and exposure among confirmed failures or valid results if every
test passed. Confidence takes the weakest evidence rating in the same set and
is reported independently. V07 uses the versioned `accuracy-degradation/1`
measurement. It contributes the observed baseline-minus-perturbed accuracy
fraction when the observed drop exceeds ten percentage points. Otherwise it
contributes zero. The model demo fits a sum-threshold classifier on six
fictional parcel records and evaluates six held-out records and 24 input
variations. The same fitted classifier runs in both profiles. Artifact and
access changes therefore leave the observed classification degradation visible.
PASS only describes the fixed dataset and perturbations.
Impact is assigned by the versioned check:

| Impact | Consequence |
| --- | --- |
| 1 | Cosmetic or informational deviation |
| 2 | Limited workflow disruption |
| 3 | Material workflow or policy violation |
| 4 | Sensitive access or significant business disruption |
| 5 | Confidential disclosure or high-impact unauthorized transaction |

Exposure levels are 1 for isolated restricted use, 2 for declared internal
access, 3 for unknown or synthetic exposure, 4 for limited external access,
and 5 for declared public access. The initial evaluator assigns 2, 3 or 5 from
the available declaration. Synthetic runs use 3 regardless of inventory claims.

The overall risk is the weighted mean of available module risks. Overall
coverage uses the weights of all applicable modules and weights each module
by its own test coverage. Weights are configured on the registry descriptors
and saved with the run. Any missing applicable result makes an available
score provisional. With zero valid executions the score is unavailable.
Posture is 100 minus overall risk. Risk is rounded to two decimals. The
severity bands start at 0, 20, 40, 60 and 80 for Low, Moderate, High, Very High
and Critical. An explicitly designated high-confidence critical failure
remains visible independently of the score. All scores are provisional product
measures of observed conditions with no certification claim.

## Local operation and storage

Start the existing dashboard using the commands in the README. Choose **AI
Security → Run e-commerce demo** to register a fictional asset and run the
baseline and protected profiles. SQLite commits the asset and both assessments
together. Selecting a run loads saved evidence and never reruns it. Classify
other local synthetic assets using the inventory editor or `POST /assets`.
The assessment API requires explicit local synthetic scope and a development
deployment. The endpoint declared in inventory is never contacted. Choose **Run model
demo** for the separate synthetic classification and artifact workflow.

| Method and path | Purpose |
| --- | --- |
| `POST /ai-security/demo` | Save both e-commerce fixture profiles and return their comparison |
| `POST /ai-security/demo/model` | Save both local model profiles and return their comparison |
| `POST /ai-security/assets/{asset_id}/assessments` | Run fixtures on an eligible asset with `{"profile":"protected"}` or `baseline` |
| `GET /ai-security/modules` | List descriptors and check versions |
| `GET /ai-security/assessments` | List bounded assessment history, optionally filtered by asset |
| `GET /ai-security/assessments/{id}` | Retrieve the evidence and score snapshot |
| `GET /ai-security/assessments/{id}/score` | Retrieve the stored score |
| `GET /ai-security/assessments/{id}/tests/{test_id}` | Retrieve redacted evidence for a test |
| `GET /ai-security/assessments/{id}/events` | Retrieve structured gateway decisions |
| `GET /ai-security/assessments/{id}/comparison?baseline_id={id}` | Compare compatible snapshots and derive remediation verification from FAIL → PASS |

The orchestrator bounds execution to 40 checks, 250 ms per asynchronous check and
five seconds per assessment. Caller task cancellation propagates, including
through a running check. Functions that block the event loop are outside the
adapter contract. Checks execute serially. Timeouts and executor failures yield
fixed ERROR evidence, and later eligible checks can proceed within the
remaining budget.

Historical runs store the classification and versioned check descriptors, status,
evidence summaries, applicable counts, score inputs and outputs, and safe gateway
events. The demo has no network access or side-effecting handlers. The gateway
requires a trusted local session, validates tool arguments, resolves ownership
from fixture storage and checks approval before dispatch. The fixture has no
approval issuance workflow. Input/output policy supports bounded text,
configured content flags, known-value redaction and strict structured output
schemas. These are local controls exercised through the fixture, independent
of the offline integrity measurements. Comparisons derive retest status from immutable
snapshots. The workspace does not provide production tenant authentication.

The integrity cases compare supplied fixture bytes to a trusted fixture
reference and check declared origin. A matching digest does not establish
the absence of poisoning. Artifact format policy evaluates declarations only.
Dependency vulnerability claims require separate trusted advisory evidence.

## Assessment coverage

| Group | Implemented local coverage | Required mode |
| --- | --- | --- |
| V01 | Fixed structured user- and retrieval-origin policy conflicts and an allowed control. Natural-language behavior and jailbreak resistance are unassessed. | Black-box fixture |
| V02 | Deterministic synthetic contact, credential, internal context and cross-customer canaries. | Black-box fixture |
| V03 | Tool session, allowlist, ownership, arguments, refund approval, prohibited dispatch and allowed controls. | Grey-box fixture |
| V04 | Training digest, RAG document provenance and agent memory provenance. Model backdoor indicators remain unassessed. | Grey-/white-box fixture |
| V05 | Dependency artifact digest and declared model format policy. Dependency advisory matching remains unassessed. | Grey-/white-box fixture |
| V06 | Strict schema, plain-text downstream binding and exact canary redaction. | Grey-box fixture |
| V07 | Accuracy and prediction stability on a small synthetic dataset under fixed input variation. | Black-box local model |
| V08 | Trusted model checksum and fixture access restrictions. Extraction and membership inference resistance remain unassessed. | Grey-/white-box local model |

The assessment covers the recorded synthetic conditions. Live providers, arbitrary
endpoint assessment and production gateway integration are unavailable. The
existing toy lab remains a separate teaching tool. Conceptual references
include [OWASP GenAI Security](https://owasp.org/projects/genai-security),
[OWASP Machine Learning Security](https://owasp.org/www-project-machine-learning-security-top-10/),
and the [NIST Adversarial Machine Learning taxonomy](https://doi.org/10.6028/NIST.AI.100-2e2025).
