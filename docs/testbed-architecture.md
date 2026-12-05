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
