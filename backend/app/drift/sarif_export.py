"""Export AegisBrain drift findings and attack paths as SARIF 2.1.0 for CI/GitHub Code Scanning."""

from __future__ import annotations

from typing import Any

from app.db.models import DriftFinding

_SARIF_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}

_CVSS_BY_SEV: dict[str, str] = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.5",
    "low": "3.0",
}


def export_findings_to_sarif(
    *,
    tenant_slug: str,
    findings: list[DriftFinding],
    attack_paths: list[dict[str, Any]],
    app_version: str = "0.4.0",
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 JSON report from open drift findings and top attack paths."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in findings:
        if finding.status != "open":
            continue
        sev = finding.severity.lower()
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": {"text": finding.title[:160]},
                "properties": {
                    "security-severity": _CVSS_BY_SEV.get(sev, "6.0"),
                    "tags": ["security", finding.domain, *(finding.control_codes or [])],
                },
            }
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _SARIF_LEVEL.get(sev, "warning"),
                "message": {
                    "text": (
                        f"[{tenant_slug}] {finding.title} "
                        f"(resource={finding.resource_key}, "
                        f"controls={', '.join(finding.control_codes or []) or 'none'})"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"aegisbrain/{finding.resource_key}"},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "domain": finding.domain,
                    "severity": sev,
                    "control_codes": list(finding.control_codes or []),
                },
            }
        )

    if attack_paths:
        rule_id = "BRAIN-PATH-001"
        rules_by_id[rule_id] = {
            "id": rule_id,
            "name": "ReachableCrownJewelAttackPath",
            "shortDescription": {"text": "Deterministic attack path reaches a crown-jewel asset"},
            "properties": {
                "security-severity": "9.2",
                "tags": ["security", "attack-path", "aegisbrain"],
            },
        }
        for idx, path in enumerate(attack_paths[:10]):
            score = float(path.get("composite_score", 0.0))
            results.append(
                {
                    "ruleId": rule_id,
                    "level": "error" if score >= 70.0 else "warning",
                    "message": {
                        "text": (
                            f"[{tenant_slug}] Attack path #{idx + 1}: "
                            f"{path.get('entry_label', 'entry')} -> "
                            f"{path.get('target_label', 'crown-jewel')} "
                            f"(score={score}/100, hops={path.get('hop_count', 0)})"
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": f"aegisbrain/attack-paths/{idx + 1}"
                                },
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                    "properties": {
                        "composite_score": score,
                        "hop_count": path.get("hop_count", 0),
                    },
                }
            )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AegisBrain",
                        "version": app_version,
                        "informationUri": "https://github.com/adamblansett/ai-security-brain",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
