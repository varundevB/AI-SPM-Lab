"""Deterministic exports of saved observations with contextual guidance links."""

import html
import json
import re
from collections import Counter
from copy import deepcopy

from app.scans import Scan

REFERENCES = [
    {
        "id": "owasp-api2-2023", "title": "OWASP API2:2023 Broken Authentication",
        "url": "https://api-security.owasp.org/editions/2023/en/0xa2-broken-authentication/",
        "related_rule_ids": ["AUTH-001"],
        "relationship": "Authentication context; this rule checks only the owner's enabled/disabled declaration.",
    },
    {
        "id": "owasp-api8-2023", "title": "OWASP API8:2023 Security Misconfiguration",
        "url": "https://api-security.owasp.org/editions/2023/en/0xa8-security-misconfiguration/",
        "related_rule_ids": ["EXPOSURE-001", "TRANSPORT-001"],
        "relationship": "Configuration context; declared exposure and URL scheme do not verify deployment configuration.",
    },
    {
        "id": "owasp-api5-2023", "title": "OWASP API5:2023 Broken Function Level Authorization",
        "url": "https://api-security.owasp.org/editions/2023/en/0xa5-broken-function-level-authorization/",
        "related_rule_ids": ["PERMISSIONS-001"],
        "relationship": "Authorization context; permission categories do not test function-level authorization.",
    },
    {
        "id": "nist-ai-rmf-1", "title": "NIST AI Risk Management Framework 1.0",
        "url": "https://www.nist.gov/itl/ai-risk-management-framework",
        "related_rule_ids": [],
        "relationship": "Risk-management context only; no NIST control coverage or compliance is assessed.",
    },
]
LIMITATIONS = [
    "This report describes saved declarations; no live endpoint or real LLM was tested.",
    "Unknown checks are not passes. Zero findings do not establish complete configuration or security.",
    "OWASP and NIST references provide context, not certification or comprehensive control mappings.",
    "Synthetic simulator evaluations are separate and are not included in this asset scan report.",
]


def build_report(scan: Scan) -> dict:
    counts = Counter(finding.severity for finding in scan.findings)
    return {
        "schema_version": "1", "guidance_catalog_version": "1",
        "basis": "declared_configuration",
        "summary": {
            "checks": scan.evaluation.summary.model_dump(),
            "findings_by_severity": {"high": counts["high"], "medium": counts["medium"]},
        },
        "scan": scan.model_dump(mode="json"),
        "references": deepcopy(REFERENCES), "limitations": list(LIMITATIONS),
    }


def render_json(scan: Scan) -> str:
    return json.dumps(build_report(scan), ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def _text(value) -> str:
    """Treat dynamic values as one line of Markdown text, including table cells."""
    normalized = " ".join(str(value).splitlines())
    normalized = "".join(char for char in normalized if ord(char) >= 32 and ord(char) != 127)
    escaped = html.escape(normalized, quote=True)
    return re.sub(r"([\\`*_{}\[\]()#+.!|])", r"\\\1", escaped)


def render_markdown(scan: Scan) -> str:
    report = build_report(scan)
    snapshot = report["scan"]["asset_snapshot"]
    lines = [
        "# AI-SPM scan report", "",
        f"Scan: {_text(scan.id)}  ",
        f"Asset: {_text(scan.asset_id)}  ",
        f"Observed: {_text(report['scan']['created_at'])}  ",
        f"Policy: {_text(scan.evaluation.policy_version)} | Basis: declared configuration  ",
        "Report schema: 1 | Guidance catalog: 1", "",
        "## Asset snapshot", "", "| Field | Saved value |", "| --- | --- |",
    ]
    for field in ("name", "asset_type", "owner", "environment", "endpoint_url", "provider", "model_name", "tags"):
        value = snapshot[field]
        if isinstance(value, list):
            value = ", ".join(value)
        lines.append(f"| {_text(field)} | {_text(value) if value is not None else 'Not declared'} |")
    lines.extend(["", "## Summary", "", "| Measure | Count |", "| --- | --- |"])
    for name, count in report["summary"]["checks"].items():
        lines.append(f"| {_text(name)} checks | {count} |")
    for severity, count in report["summary"]["findings_by_severity"].items():
        lines.append(f"| {_text(severity)} findings | {count} |")
    lines.extend([
        "", "## All checks", "", "| Rule | Status | Message | Evidence |",
        "| --- | --- | --- | --- |",
    ])
    for check in scan.evaluation.checks:
        evidence = json.dumps(check.evidence, sort_keys=True, ensure_ascii=False)
        lines.append(f"| {_text(check.rule_id)} | {_text(check.status)} | {_text(check.message)} | {_text(evidence)} |")
    lines.extend(["", "## Findings", ""])
    if not scan.findings:
        lines.append("No failed-check findings were recorded. Review unknown checks separately.")
    for finding in scan.findings:
        evidence = json.dumps(finding.evidence, sort_keys=True, ensure_ascii=False)
        lines.extend([
            f"### {_text(finding.rule_id)}: {_text(finding.title)}", "",
            f"- Finding ID: {_text(finding.id)}",
            f"- Severity: {_text(finding.severity)}",
            f"- Observation: {_text(finding.message)}",
            f"- Evidence: {_text(evidence)}",
            f"- Remediation: {_text(finding.remediation)}", "",
        ])
    lines.extend(["", "## Limits", ""])
    lines.extend(f"- {item}" for item in report["limitations"])
    lines.extend(["", "## Contextual references", ""])
    for reference in report["references"]:
        rules = ", ".join(reference["related_rule_ids"]) or "General risk context"
        lines.extend([
            f"- [{reference['title']}]({reference['url']}) — {_text(rules)}.",
            f"  {reference['relationship']}",
        ])
    return "\n".join(lines).rstrip() + "\n"
