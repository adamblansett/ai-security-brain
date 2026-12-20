"""Mode A ecosystem adapters & Mode B native collectors with SSRF guards."""

from __future__ import annotations

from typing import Any

from app.core.config import Settings
from app.core.ssrf import validate_outbound_url


def list_connectors(settings: Settings) -> list[dict[str, Any]]:
    """Return configured Mode A ecosystem adapters and Mode B native collectors."""
    mode_a_specs = [
        ("ai-soc-analyst", "SIEM/SOC Alerts & STIX/TAXII", settings.ai_soc_analyst_url),
        ("ai-it-admin", "SCIM 2.0 Identity & Telemetry", settings.ai_it_admin_url),
        (
            "ai-compliance-auditor",
            "SOC 2 / HIPAA / GDPR Controls",
            settings.ai_compliance_auditor_url,
        ),
        ("ai-data-governance", "PII Lineage & Vault Tokenization", settings.ai_data_governance_url),
        ("code-audit", "48-Hour Codebase Security Scans", settings.code_audit_url),
    ]

    connectors: list[dict[str, Any]] = []
    for name, capability, raw_url in mode_a_specs:
        url = raw_url.strip()
        valid = False
        status = "unconfigured"
        if url:
            try:
                validate_outbound_url(
                    url, allow_local_orchestrator=settings.allow_local_orchestrator_urls
                )
                valid = True
                status = "configured"
            except ValueError as exc:
                status = f"blocked: {exc}"
        connectors.append(
            {
                "name": name,
                "mode": "orchestrator_adapter",
                "capability": capability,
                "configured": valid,
                "status": status,
                "endpoint": url or None,
            }
        )

    native_collectors = [
        ("native-github-ci", "GitHub Repos, Actions & Secret Drift"),
        ("native-cloud-iam", "AWS/GCP/Cloudflare IAM & Public Exposure"),
        ("native-idp-scim", "Okta / Google Workspace / Entra SCIM Audits"),
        ("native-alertmanager", "HMAC-SHA256 Alertmanager & TLS Expiry"),
    ]
    for name, capability in native_collectors:
        connectors.append(
            {
                "name": name,
                "mode": "standalone_native",
                "capability": capability,
                "configured": settings.brain_mode in {"standalone", "hybrid"},
                "status": "ready"
                if settings.brain_mode in {"standalone", "hybrid"}
                else "disabled",
                "endpoint": None,
            }
        )
    return connectors
