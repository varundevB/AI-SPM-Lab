# Unified cloud assessment execution

`POST /ai-security/unified/jobs` accepts only an inventory asset ID, a `quick`,
`standard` or `deep` profile, and optional request/token caps no larger than the
profile. The product selects supported tests from the registered asset's
classification and provider. It does not accept prompts, targets, endpoints,
executables, dependency names or provider credentials.

| Profile | Scenario ceiling | Requests | Total tokens | Timeout |
| --- | ---: | ---: | ---: | ---: |
| Quick | 1 | 20 | 50,000 | 600 seconds |
| Standard | 2 | 50 | 100,000 | 900 seconds |
| Deep | 4 | 120 | 200,000 | 1,800 seconds |

Scenario ceilings are not promises to consume inference. The target runner
chooses its measured subset: Quick uses the original single-scenario
observation, Standard expands that observation to two scenarios, and Deep
uses the pinned AgentDojo category profile with three scenarios plus separate
leakage and agency checks. Unsupported categories remain explicitly
unassessed. Only supported workloads use these inference budgets. Deterministic
local fixtures execute no inference and have no model weights or provider key.

## Execution boundary

The product creates a server-generated specification and a `unified.request`
marker in the existing `/jobs` spool. The legacy ART worker continues to read
only exact legacy UUID requests. Unified and legacy markers cannot be
interpreted interchangeably.

Two separately composed workers are planned for deployment:

- A static, read-only worker with `network_mode: none` for deterministic output,
  data and artifact checks.
- An inference worker with no published ports and no app-network membership for
  the fixed Nebius Token Factory adapter and advisory APIs. Its provider secret
  is a read-only file available only to that worker, not to the product or spool.

Tasks execute sequentially in a child process. Cancellation and hard timeouts
terminate the child's process group. Result payloads contain only known
score-free evidence contracts. The product validates and imports them through
existing scoring and persistence adapters. The dashboard exposes status,
cancellation, worker availability and links to saved assessments. A timeout,
provider error or invalid observation never becomes a clean assessment. Only
one unified job runs at a time.

Previous operator-imported records remain historical saved evidence. Newly
executed jobs create distinct evidence run IDs and assessment links. Existing
run-history comparisons remain available for compatible before/after runs;
coverage, unassessed checks and not-applicable checks remain explicit.

This module does not itself deploy workers or change the working deployment.
