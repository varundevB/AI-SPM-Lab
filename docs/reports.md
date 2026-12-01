# Saved-scan reports

`GET /scans/{scan_id}/report` exports a stored observation. The `format` query
accepts `json` (default), `markdown`, or `csv`; unsupported formats and invalid UUIDs
return `422`, and missing scans return `404`. Download filenames use the scan
UUID, with `.json`, `.md`, or `.csv` extensions, attachment disposition, and `nosniff`.

```mermaid
flowchart LR
    Request["Report request with scan UUID"] --> Store["Read saved scan"]
    Store --> Found{"Observation exists?"}
    Found -->|"No"| Missing["404 scan not found"]
    Found -->|"Yes"| Report["Saved evidence and severity summary"]
    Catalog["Versioned contextual reference catalog"] --> Report
    Report --> JSON["Canonical JSON download"]
    Report --> Markdown["Escaped Markdown download"]
    Report --> CSV["Spreadsheet-safe table of every saved check"]
```

No rule evaluator or fixture simulator is invoked. Asset snapshots, evaluation
outcomes, finding IDs, and evidence come from the stored scan. Finding severity
counts derive from saved findings; unknown outcomes remain in their own check
count. Exporting does not create or modify a scan, even after the inventory asset
is changed or deleted.

The report schema and guidance catalog are versioned independently, currently
`1`. JSON uses sorted object keys and a final newline. Markdown uses fixed section
order, normalizes dynamic text to one line, and escapes HTML, Markdown links,
backticks, and table separators. No export-time timestamp is added, so the same
scan produces identical bytes for a fixed report/catalog implementation.

CSV is a flat table of all checks, including unknown/pass results. It includes
saved asset/scan IDs, observation time, rule/status, severity, evidence JSON,
remediation, and finding IDs where present. It omits the JSON/Markdown reference
catalog and full metadata sections. Spreadsheet formula prefixes are neutralized
with an apostrophe without changing stored values or JSON exports.

## Reference scope

The reference relationships are project annotations for context, not OWASP or
NIST endorsements or formal coverage mappings:

| Official source | Context in this report | Evaluation boundary |
| --- | --- | --- |
| [OWASP API2:2023 Broken Authentication](https://api-security.owasp.org/editions/2023/en/0xa2-broken-authentication/) | `AUTH-001` | Only an authentication declaration is checked; no authentication flow is tested |
| [OWASP API8:2023 Security Misconfiguration](https://api-security.owasp.org/editions/2023/en/0xa8-security-misconfiguration/) | `EXPOSURE-001`, `TRANSPORT-001` | Only exposure declarations and URL scheme are checked; deployed configuration is not inspected |
| [OWASP API5:2023 Broken Function Level Authorization](https://api-security.owasp.org/editions/2023/en/0xa5-broken-function-level-authorization/) | `PERMISSIONS-001` | Only permission categories are checked; actual function-level authorization is not tested |
| [NIST AI RMF 1.0](https://www.nist.gov/itl/ai-risk-management-framework) | General AI risk-management context | No NIST control coverage or compliance is assessed |

The synthetic injection/leakage lab is separate from asset configuration scans.
Its simulator outcomes are not inserted into a report for an untested real asset.
Reports provide neither live security assurance nor a compliance certificate.
