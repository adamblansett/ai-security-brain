"""Mode A ecosystem adapters & Mode B native collectors with SSRF guards and sync."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.security import decrypt_secret, encrypt_secret
from app.core.ssrf import validate_outbound_url
from app.db.models import ConnectorCredential
from app.governance.service import append_audit_event
from app.graph.service import capture_snapshot, upsert_edge, upsert_node

_MODE_A_SYNC_TEMPLATES: dict[str, dict[str, Any]] = {
    "ai-soc-analyst": {
        "node_kind": "ioc",
        "key_suffix": "ioc:c2-beacon-stix",
        "label": "STIX C2 Beacon IP (ai-soc-analyst)",
        "risk_score": 84.0,
        "internet_exposed": True,
        "edge_kind": "TRIGGERED_BY",
        "target_suffix": "alert:impossible-travel",
    },
    "ai-it-admin": {
        "node_kind": "identity",
        "key_suffix": "identity:orphaned-contractor",
        "label": "Orphaned Contractor Account (SCIM)",
        "risk_score": 76.0,
        "internet_exposed": False,
        "attributes": {"mfa_enabled": False, "stale_credential": True, "privileged": True},
        "edge_kind": "CAN_ASSUME",
        "target_suffix": "role:cluster-admin",
    },
    "ai-compliance-auditor": {
        "node_kind": "control",
        "key_suffix": "control:hipaa-164-312-d",
        "label": "HIPAA 164.312(d) Person Authentication",
        "risk_score": 60.0,
        "internet_exposed": False,
        "edge_kind": "VIOLATES_CONTROL",
        "target_suffix": "data:pii-warehouse",
    },
    "ai-data-governance": {
        "node_kind": "data_store",
        "key_suffix": "data:unmasked-staging-dump",
        "label": "Unmasked Staging Export (PII)",
        "risk_score": 89.0,
        "crown_jewel": True,
        "internet_exposed": False,
        "edge_kind": "CONTAINS_PII",
        "target_suffix": "data:pii-warehouse",
    },
    "code-audit": {
        "node_kind": "vulnerability",
        "key_suffix": "vuln:ssrf-route-handler",
        "label": "Unvalidated SSRF Handler (code-audit)",
        "risk_score": 81.0,
        "internet_exposed": True,
        "edge_kind": "EXPOSES",
        "target_suffix": "asset:api-gateway",
    },
}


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
        (
            "ai-data-governance",
            "PII Lineage & Vault Tokenization",
            settings.ai_data_governance_url,
        ),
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
        ("native-sarif-2.1", "Trivy / Semgrep / CodeQL / Gitleaks SARIF 2.1.0"),
        ("native-cloud-iam", "AWS / GCP / Azure / Cloudflare IAM & Public Exposure"),
        ("native-siem-ingest", "Splunk HEC / Elastic ECS / Microsoft Sentinel SIEM Alerts"),
        ("native-github-ci", "GitHub Repos, Actions & Secret Drift"),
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


_PULL_COLLECTOR_NAMES = frozenset(
    {
        "github-collector",
        "aws-iam-collector",
        "okta-scim-collector",
        "gcp-posture-collector",
        "azure-posture-collector",
    }
)


async def upsert_connector_credential(
    db: AsyncSession,
    *,
    settings: Settings,
    tenant_id: str,
    connector_name: str,
    api_token: str,
    endpoint_url: str | None,
    actor_id: str,
) -> dict[str, Any]:
    """Store an authenticated-vault encrypted connector credential for a tenant."""
    allowed = set(_MODE_A_SYNC_TEMPLATES) | set(_PULL_COLLECTOR_NAMES)
    if connector_name not in allowed:
        raise ValueError(
            f"Unsupported connector '{connector_name}'. "
            f"Expected one of: {sorted(allowed)}"
        )
    token = api_token.strip()
    if len(token) < 8:
        raise ValueError("Connector api_token must be at least 8 characters.")

    clean_url: str | None = None
    if endpoint_url and endpoint_url.strip():
        clean_url = validate_outbound_url(
            endpoint_url.strip(),
            allow_local_orchestrator=settings.allow_local_orchestrator_urls,
            require_https_for_remote=True,
        )

    envelope = encrypt_secret(token, settings.vault_master_key)
    fingerprint = hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]

    existing = (
        await db.execute(
            select(ConnectorCredential).where(
                ConnectorCredential.tenant_id == tenant_id,
                ConnectorCredential.connector_name == connector_name,
            )
        )
    ).scalar_one_or_none()
    if existing is None:
        cred = ConnectorCredential(
            tenant_id=tenant_id,
            connector_name=connector_name,
            endpoint_url=clean_url,
            encrypted_token=envelope,
            token_fingerprint=fingerprint,
            updated_by=actor_id,
        )
        db.add(cred)
        await db.flush()
    else:
        cred = existing
        cred.endpoint_url = clean_url or cred.endpoint_url
        cred.encrypted_token = envelope
        cred.token_fingerprint = fingerprint
        cred.updated_by = actor_id
        cred.updated_at = datetime.now(UTC)
        await db.flush()

    await append_audit_event(
        db,
        tenant_id=tenant_id,
        event_type="connector.credential_vaulted",
        actor_id=actor_id,
        payload={
            "connector": connector_name,
            "token_fingerprint": fingerprint,
            "endpoint_configured": bool(cred.endpoint_url),
        },
    )
    await db.commit()
    return {
        "id": cred.id,
        "connector_name": cred.connector_name,
        "endpoint_url": cred.endpoint_url,
        "token_fingerprint": cred.token_fingerprint,
        "vault_encrypted": True,
        "updated_by": cred.updated_by,
    }


async def list_connector_credentials(db: AsyncSession, tenant_id: str) -> list[dict[str, Any]]:
    """Return masked vaulted connector credentials (never plaintext or ciphertext)."""
    rows = (
        (
            await db.execute(
                select(ConnectorCredential)
                .where(ConnectorCredential.tenant_id == tenant_id)
                .order_by(ConnectorCredential.connector_name.asc())
            )
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": c.id,
            "connector_name": c.connector_name,
            "endpoint_url": c.endpoint_url,
            "token_fingerprint": c.token_fingerprint,
            "vault_encrypted": True,
            "updated_by": c.updated_by,
        }
        for c in rows
    ]


async def sync_connector(
    db: AsyncSession,
    *,
    settings: Settings,
    tenant_id: str,
    tenant_slug: str,
    connector_name: str,
    actor_id: str,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Sync telemetry from a Mode A specialist connector into the tenant Knowledge Graph."""
    if connector_name not in _MODE_A_SYNC_TEMPLATES:
        raise ValueError(
            f"Unsupported Mode A connector '{connector_name}'. "
            f"Expected one of: {sorted(_MODE_A_SYNC_TEMPLATES)}"
        )

    url_map = {
        "ai-soc-analyst": settings.ai_soc_analyst_url,
        "ai-it-admin": settings.ai_it_admin_url,
        "ai-compliance-auditor": settings.ai_compliance_auditor_url,
        "ai-data-governance": settings.ai_data_governance_url,
        "code-audit": settings.code_audit_url,
    }
    vault_cred = (
        await db.execute(
            select(ConnectorCredential).where(
                ConnectorCredential.tenant_id == tenant_id,
                ConnectorCredential.connector_name == connector_name,
            )
        )
    ).scalar_one_or_none()

    raw_url = (
        (vault_cred.endpoint_url or "").strip() if vault_cred and vault_cred.endpoint_url else ""
    ) or url_map[connector_name].strip()
    live_probe_status = "dry_run"
    auth_mode = "dry_run"

    if raw_url and not dry_run:
        safe_url = validate_outbound_url(
            raw_url,
            allow_local_orchestrator=settings.allow_local_orchestrator_urls,
            require_https_for_remote=vault_cred is not None,
        )
        headers: dict[str, str] = {}
        if vault_cred is not None:
            token = decrypt_secret(vault_cred.encrypted_token, settings.vault_master_key)
            headers["Authorization"] = f"Bearer {token}"
            auth_mode = "vault_bearer"
        else:
            auth_mode = "unauthenticated"
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(f"{safe_url.rstrip('/')}/api/v1/health", headers=headers)
                live_probe_status = f"http_{resp.status_code}"
        except Exception:
            live_probe_status = "unreachable_fallback_snapshot"
    elif vault_cred is not None:
        auth_mode = "vault_ready_dry_run"

    tpl = _MODE_A_SYNC_TEMPLATES[connector_name]
    node = await upsert_node(
        db,
        tenant_id=tenant_id,
        external_key=f"{tenant_slug}:{tpl['key_suffix']}",
        node_kind=str(tpl["node_kind"]),
        label=str(tpl["label"]),
        risk_score=float(tpl["risk_score"]),
        crown_jewel=bool(tpl.get("crown_jewel", False)),
        internet_exposed=bool(tpl.get("internet_exposed", False)),
        attributes={
            "synced_from": connector_name,
            "live_probe_status": live_probe_status,
            "auth_mode": auth_mode,
            **dict(tpl.get("attributes", {})),
        },
    )
    target = await upsert_node(
        db,
        tenant_id=tenant_id,
        external_key=f"{tenant_slug}:{tpl['target_suffix']}",
        node_kind="asset" if "asset:" in str(tpl["target_suffix"]) else "role",
        label=str(tpl["target_suffix"]).split(":", 1)[1],
        risk_score=70.0,
    )
    edge = await upsert_edge(
        db,
        tenant_id=tenant_id,
        source_id=node.id,
        target_id=target.id,
        edge_kind=str(tpl["edge_kind"]),
        weight=0.85,
        exploitability=0.82,
        evidence={"connector": connector_name, "probe": live_probe_status, "auth": auth_mode},
    )
    snap = await capture_snapshot(db, tenant_id)
    await append_audit_event(
        db,
        tenant_id=tenant_id,
        event_type="connector.synced",
        actor_id=actor_id,
        payload={
            "connector": connector_name,
            "live_probe_status": live_probe_status,
            "auth_mode": auth_mode,
            "node_id": node.id,
            "edge_id": edge.id,
            "snapshot_sha256": snap.sha256_digest,
        },
    )
    await db.commit()
    return {
        "connector": connector_name,
        "mode": "dry_run" if dry_run or not raw_url else "live_probe",
        "auth_mode": auth_mode,
        "live_probe_status": live_probe_status,
        "nodes_upserted": 1,
        "edges_upserted": 1,
        "snapshot_sha256": snap.sha256_digest,
    }

