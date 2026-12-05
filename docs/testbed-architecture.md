# Product and testbed boundary

The product remains usable with its existing dependencies, configuration scans,
SQLite inventory, assessment registry and dashboard. AI-SPM-Testbed is a
separate private repository with its own local environment. A versioned JSON
evidence envelope connects the repositories. The product interprets evidence,
computes risk and persists observations. Neither an official score nor expected
security labels cross the boundary from the runner.

| Project | Role | Verified interface and disposition |
| --- | --- | --- |
| [OWASP AI Vulnerabilities Playground](https://github.com/OWASP/AI-Vulnerabilities-Playground/tree/9e5565e134454c6382cbaea36ae3cb8817ec2fe3) | Application target | MIT, FastAPI streaming through local Ollama, React/Vite UI, synthetic per-lab secrets and agent/RAG subsystems. Upstream documents 16 GB RAM and 10 GB of free disk as the CPU-only minimum. This Mac has 8 GB RAM and about 9 GB free. Compatibility metadata only. Scenario execution, ground truth, remote provider support and smaller-model compatibility remain unverified. |
| [ART 1.20.1](https://github.com/Trusted-AI/adversarial-robustness-toolbox/releases/tag/1.20.1) | ML executor | MIT, scikit-learn estimator interface, installed separately on Python 3.12. The first runner measures fixed, benign input variation on the bundled Iris data. |
| ModelScan and pip-audit | Static analysts | Deferred for targeted compatibility and advisory-source validation. |
| AgentDojo | Research benchmark and evaluator | Deferred. Scanner effectiveness and application utility require their own measurements. |
| SecureShop | Application target | Deferred pending verified compatibility and completion of the application milestone. |

Application inference credentials were unavailable in the assessment environment.
No inference models or upstream target repositories are required for the initial
ART runner. Target catalogue metadata indicates availability explicitly.
Unverified application capabilities remain unassessed. Future validation must
keep independent expected outcomes out of the product execution process.

See [Benchmark evidence contract 1.0](contracts/benchmark-evidence-v1.md) for
the handoff. The original fixture demonstrations remain available through the
product and retain their SIMULATED label.

## Reproduce the local integration

In AI-SPM-Testbed, follow the runner README to build its isolated Python
environment and save the benchmark envelope.

```bash
.venv/bin/python -m ai_spm_testbed run-art > /tmp/ai-spm-art-evidence.json
```

With the product running on loopback, register a local benchmark asset once.

```bash
curl -fsS http://127.0.0.1:8000/assets \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "Iris ART benchmark",
    "asset_type": "model",
    "owner": "Local benchmark",
    "ai_security": {
      "system_type": "ml_model",
      "deployment": "local",
      "scope": "benchmark_local",
      "modes": ["BLACK_BOX"]
    }
  }'
```

Use the returned asset ID to import the saved evidence.

```bash
curl -fsS http://127.0.0.1:8000/ai-security/assets/ASSET_ID/benchmark-assessments \
  -H 'Content-Type: application/json' \
  --data-binary @/tmp/ai-spm-art-evidence.json
```

Open **AI Security** to review the saved run and its ART and scikit-learn
versions. `GET /ai-security/modules?basis=BENCHMARK` returns the applicable
registry descriptors for benchmark imports. An identical import for the same asset and runner ID returns the
existing assessment. Reusing an ID with different evidence returns a conflict.
To retest, run the isolated runner again and import its new envelope for the
same asset. The benchmark tab shows model risk independently of configuration
scans. Risk coverage reflects only measures the product could validate.
