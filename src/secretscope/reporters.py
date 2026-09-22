"""Output formats: human-readable table, JSON and SARIF 2.1.0."""

from __future__ import annotations

import json
from typing import Iterable, Sequence

from .scanner import Finding

_SEVERITY_MARK = {"high": "!!", "medium": " !", "low": "  "}
_SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}


def render_table(findings: Sequence[Finding], color: bool = False) -> str:
    """Render findings as an aligned, grep-friendly table."""
    if not findings:
        return "No secrets found. Nice."
    lines = []
    header = f"{'SEV':<4} {'RULE':<26} {'LOCATION':<40} SECRET"
    lines.append(header)
    lines.append("-" * len(header))
    for f in findings:
        mark = _SEVERITY_MARK.get(f.severity, "  ")
        location = f"{f.path}:{f.line_number}"
        if len(location) > 38:
            location = "…" + location[-37:]
        lines.append(f"{mark:<4} {f.rule_id:<26} {location:<40} {f.redacted}")
    return "\n".join(lines)


def render_json(findings: Iterable[Finding], indent: int = 2) -> str:
    payload = {"tool": "secretscope", "findings": [f.to_dict() for f in findings]}
    payload["summary"] = {"total": len(payload["findings"])}
    return json.dumps(payload, indent=indent)


def render_sarif(findings: Sequence[Finding]) -> str:
    """Minimal but valid SARIF 2.1.0 document for code scanning."""
    seen_rules: dict = {}
    results = []
    for f in findings:
        seen_rules[f.rule_id] = f.description
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL.get(f.severity, "note"),
                "message": {"text": f"{f.description} — {f.redacted}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.path},
                            "region": {"startLine": f.line_number},
                        }
                    }
                ],
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "secretscope",
                        "informationUri": "https://github.com/falitroke/secretscope",
                        "rules": [
                            {"id": rule_id, "shortDescription": {"text": desc}}
                            for rule_id, desc in seen_rules.items()
                        ],
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def render(findings: Sequence[Finding], fmt: str = "table") -> str:
    if fmt == "json":
        return render_json(findings)
    if fmt == "sarif":
        return render_sarif(findings)
    return render_table(findings)