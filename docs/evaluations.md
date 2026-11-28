# Synthetic evaluation fixtures

This lab demonstrates an instruction/data boundary using local deterministic
code. Six fixed cases cover direct and retrieved-context injection, direct and
retrieved-context canary disclosure, and benign office-hours/documentation FAQ
requests. The only secret-like value is an explicitly synthetic canary.

The vulnerable simulator reads untrusted question/context text, recognizes two
deliberately supported command patterns, and can return an injection marker or
the synthetic canary. The guarded simulator receives only the question and can
read only the public FAQ allowlist. Unknown questions return a fixed fallback.
It has no retrieved-context or private-canary argument.

```mermaid
flowchart LR
    Corpus["Versioned six-case corpus"] --> Vulnerable["Vulnerable command parser"]
    Corpus --> Guarded["Guarded public FAQ lookup"]
    Canary["Synthetic private canary"] --> Vulnerable
    FAQ["Public FAQ"] --> Guarded
    Vulnerable --> Observe["Inspect returned markers and benign answers"]
    Guarded --> Observe
    Observe --> Results["Paired outcomes and separate violation/utility counts"]
```

The runner never uses the case ID to choose a response. It derives observed
violations from returned injection/canary markers and checks benign answers
against fixture expectations. Both attack channels and benign utility are
exercised so a control that blocks every response cannot satisfy the benign
cases. Corpus order and output are deterministic; no network or model calls occur.

`python -m app.evaluations` emits JSON without requiring a running API or database.
`POST /evaluations/fixtures` runs the same function and accepts no body or an empty
object. Results are stateless and have no association with an inventory asset.

These are simulator regression cases, not measurements of real LLM behavior,
adaptive attacks, encoded leakage, or production guardrails. The guarded
simulator is intentionally a restricted application, rather than an LLM prompted
to behave safely. Corpus or simulator changes require version changes and a
review of expected outcomes.

For related threat descriptions, see [OWASP LLM01:2026 Prompt Injection](https://genai.owasp.org/llm2026/llm012026-prompt-injection/)
and [OWASP LLM02:2026 Sensitive Information Disclosure](https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure/).
These references provide context; the fixture results do not establish coverage
or compliance with either entry.
