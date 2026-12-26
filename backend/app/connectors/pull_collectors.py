"""Read-only external pull collectors for GitHub Security, AWS IAM/S3, and Okta SCIM 2.0."""

from __future__ import annotations

from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.security import decrypt_secret
from app.core.ssrf import validate_outbound_url
from app.db.models import ConnectorCredential
from app.governance.service import append_audit_event
from app.graph.service import capture_snapshot, upsert_edge, upsert_node
from app.ingestion.parsers import ingest_cloud_iam_snapshot

PULL_PROVIDERS = frozenset({"github", "aws_iam", "okta_scim"})

_CREDENTIAL_KEY_BY_PROVIDER: dict[str, str] = {
    "github": "github-collector",
    "aws_iam": "aws-iam-collector",
    "okta_scim": "okta-scim-collector",
}


async def _load_vault_cred(
    db: AsyncSession,
    *,
    settings: Settings,
    tenant_id: str,
    provider: str,
) -> tuple[str | None, str | None]:
    """Return (endpoint_url, decrypted_token) for a pull collector if vaulted."""
    cred_name = _CREDENTIAL_KEY_BY_PROVIDER[provider]
    cred = (
        await db.execute(
            select(ConnectorCredential).where(
                ConnectorCredential.tenant_id == tenant_id,
                ConnectorCredential.connector_name == cred_name,
            )
        )
    ).scalar_one_or_none()
    if cred is None:
        return None, None
    token = decrypt_secret(cred.encrypted_token, settings.vault_master_key)
    return cred.endpoint_url, token


async def pull_github_security(
    db: AsyncSession,
    *,
    settings: Settings,
    tenant_id: str,
    tenant_slug: str,
    repo_full_name: str,
    actor_id: str,
    dry_run: bool = False,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Pull read-only GitHub secret-scanning & Dependabot alerts into the Knowledge Graph."""
    repo = repo_full_name.strip() or f"{tenant_slug}/core-platform"
    endpoint, token = await _load_vault_cred(
        db, settings=settings, tenant_id=tenant_id, provider="github"
    )
    base_url = (endpoint or "https://api.github.com").rstrip("/")
    mode = "dry_run"
    secret_alerts: list[dict[str, Any]] = []
    dep_alerts: list[dict[str, Any]] = []

    if not dry_run and token:
        safe_base = validate_outbound_url(
            base_url,
            allow_local_orchestrator=settings.allow_local_orchestrator_urls,
            require_https_for_remote=True,
        )
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        mode = "live_pull"
        async with httpx.AsyncClient(timeout=8.0, transport=transport) as client:
            sec_resp = await client.get(
                f"{safe_base}/repos/{repo}/secret-scanning/alerts?state=open&per_page=25",
                headers=headers,
            )
            if sec_resp.status_code == 200 and isinstance(sec_resp.json(), list):
                secret_alerts = [a for a in sec_resp.json() if isinstance(a, dict)]
            dep_resp = await client.get(
                f"{safe_base}/repos/{repo}/dependabot/alerts?state=open&per_page=25",
                headers=headers,
            )
            if dep_resp.status_code == 200 and isinstance(dep_resp.json(), list):
                dep_alerts = [a for a in dep_resp.json() if isinstance(a, dict)]
    else:
        secret_alerts = [
            {
                "number": 101,
                "secret_type": "aws_secret_access_key",
                "secret_type_display_name": "AWS Secret Access Key (GitHub Secret Scanning)",
            }
        ]
        dep_alerts = [
            {
                "number": 202,
                "security_advisory": {
                    "summary": "Critical SSRF / Deserialization Advisory (Dependabot)",
                    "severity": "critical",
                    "cve_id": "CVE-2026-4410",
                },
            }
        ]

    repo_node = await upsert_node(
        db,
        tenant_id=tenant_id,
        external_key=f"{tenant_slug}:repo:{repo}",
        node_kind="repo",
        label=repo,
        risk_score=64.0,
        attributes={"source": "github_pull_collector", "mode": mode},
    )
    nodes_upserted = 1
    edges_upserted = 0

    for item in secret_alerts:
        num = item.get("number", 0)
        label = str(
            item.get("secret_type_display_name") or item.get("secret_type") or f"Secret #{num}"
        )
        snode = await upsert_node(
            db,
            tenant_id=tenant_id,
            external_key=f"{tenant_slug}:gh-pull:secret:{repo}:{num}",
            node_kind="secret",
            label=label[:200],
            risk_score=92.0,
            internet_exposed=True,
            attributes={
                "source": "github_pull_collector",
                "in_repo": True,
                "secret_type": str(item.get("secret_type", "unknown")),
            },
        )
        await upsert_edge(
            db,
            tenant_id=tenant_id,
            source_id=repo_node.id,
            target_id=snode.id,
            edge_kind="EXPOSES",
            weight=0.75,
            exploitability=0.9,
            evidence={"collector": "github", "alert_number": num, "mode": mode},
        )
        nodes_upserted += 1
        edges_upserted += 1

    for item in dep_alerts:
        num = item.get("number", 0)
        adv = item.get("security_advisory")
        adv_dict: dict[str, Any] = adv if isinstance(adv, dict) else {}
        sev = str(adv_dict.get("severity") or "high").lower()
        risk = 90.0 if sev == "critical" else 78.0 if sev == "high" else 56.0
        vnode = await upsert_node(
            db,
            tenant_id=tenant_id,
            external_key=f"{tenant_slug}:gh-pull:vuln:{repo}:{num}",
            node_kind="vulnerability",
            label=str(adv_dict.get("summary") or f"Dependabot alert #{num}")[:200],
            risk_score=risk,
            internet_exposed=sev in {"critical", "high"},
            attributes={
                "source": "github_pull_collector",
                "severity": sev,
                "cve_id": str(adv_dict.get("cve_id") or ""),
            },
        )
        await upsert_edge(
            db,
            tenant_id=tenant_id,
            source_id=repo_node.id,
            target_id=vnode.id,
            edge_kind="EXPOSES",
            weight=0.85,
            exploitability=0.84 if sev == "critical" else 0.72,
            evidence={"collector": "github", "alert_number": num, "mode": mode},
        )
        nodes_upserted += 1
        edges_upserted += 1

    snap = await capture_snapshot(db, tenant_id)
    await append_audit_event(
        db,
        tenant_id=tenant_id,
        event_type="collector.pulled",
        actor_id=actor_id,
        payload={
            "provider": "github",
            "repo": repo,
            "mode": mode,
            "nodes_upserted": nodes_upserted,
            "edges_upserted": edges_upserted,
            "snapshot_sha256": snap.sha256_digest,
        },
    )
    await db.commit()
    return {
        "provider": "github",
        "repo": repo,
        "mode": mode,
        "secret_alerts": len(secret_alerts),
        "dependabot_alerts": len(dep_alerts),
        "nodes_upserted": nodes_upserted,
        "edges_upserted": edges_upserted,
        "snapshot_sha256": snap.sha256_digest,
    }


async def pull_aws_iam(
    db: AsyncSession,
    *,
    settings: Settings,
    tenant_id: str,
    tenant_slug: str,
    actor_id: str,
    dry_run: bool = False,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Pull read-only AWS IAM/S3 exposure posture via vaulted read-only collector endpoint."""
    endpoint, token = await _load_vault_cred(
        db, settings=settings, tenant_id=tenant_id, provider="aws_iam"
    )
    mode = "dry_run"
    snapshot: dict[str, Any] = {
        "provider": "aws",
        "identities": [
            {
                "id": "iam-backup-operator",
                "label": "aws:iam-backup-operator (No MFA)",
                "mfa_enabled": False,
                "stale_credential": True,
                "privileged": True,
                "roles": ["s3-admin-role"],
            }
        ],
        "roles": [
            {
                "id": "s3-admin-role",
                "label": "AWS S3FullAccessAdminRole",
                "admin": True,
                "trust_all_principals": False,
                "resources": ["prod-audit-archive-s3"],
            }
        ],
        "resources": [
            {
                "id": "prod-audit-archive-s3",
                "label": "s3://prod-audit-archive",
                "resource_type": "s3_bucket",
                "public_access": True,
                "contains_pii": True,
                "crown_jewel": True,
            }
        ],
    }

    if not dry_run and endpoint and token:
        safe_url = validate_outbound_url(
            endpoint,
            allow_local_orchestrator=settings.allow_local_orchestrator_urls,
            require_https_for_remote=True,
        )
        mode = "live_pull"
        async with httpx.AsyncClient(timeout=8.0, transport=transport) as client:
            resp = await client.get(
                safe_url,
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            )
            if resp.status_code == 200 and isinstance(resp.json(), dict):
                snapshot = resp.json()

    result = await ingest_cloud_iam_snapshot(
        db,
        tenant_id=tenant_id,
        tenant_slug=tenant_slug,
        iam_payload=snapshot,
        actor_id=actor_id,
    )
    return {"provider": "aws_iam", "mode": mode, **result}


async def pull_okta_scim(
    db: AsyncSession,
    *,
    settings: Settings,
    tenant_id: str,
    tenant_slug: str,
    actor_id: str,
    dry_run: bool = False,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Pull read-only RFC 7644 SCIM 2.0 Users from Okta / Entra / IdP into the graph."""
    endpoint, token = await _load_vault_cred(
        db, settings=settings, tenant_id=tenant_id, provider="okta_scim"
    )
    mode = "dry_run"
    resources: list[dict[str, Any]] = []

    if not dry_run and endpoint and token:
        safe_base = validate_outbound_url(
            endpoint.rstrip("/"),
            allow_local_orchestrator=settings.allow_local_orchestrator_urls,
            require_https_for_remote=True,
        )
        mode = "live_pull"
        async with httpx.AsyncClient(timeout=8.0, transport=transport) as client:
            resp = await client.get(
                f"{safe_base}/scim/v2/Users?count=50",
                headers={"Authorization": f"Bearer {token}", "Accept": "application/scim+json"},
            )
            if resp.status_code == 200 and isinstance(resp.json(), dict):
                raw_res = resp.json().get("Resources")
                if isinstance(raw_res, list):
                    resources = [u for u in raw_res if isinstance(u, dict)]
    else:
        resources = [
            {
                "id": "00u-contractor-99",
                "userName": "contractor.ops@vendor.example",
                "displayName": "Vendor Ops Contractor (Okta SCIM)",
                "active": True,
                "mfaEnabled": False,
                "staleCredential": True,
                "roles": [{"value": "SuperAdmin"}],
            }
        ]

    nodes_upserted = 0
    edges_upserted = 0
    for user in resources:
        uid = str(user.get("id") or user.get("userName") or "").strip()
        if not uid:
            continue
        label = str(user.get("displayName") or user.get("userName") or uid)
        mfa_enabled = bool(user.get("mfaEnabled", True))
        stale = bool(user.get("staleCredential", False))
        raw_roles = user.get("roles")
        role_names: list[str] = []
        if isinstance(raw_roles, list):
            for r in raw_roles:
                if isinstance(r, dict) and r.get("value"):
                    role_names.append(str(r["value"]))
                elif isinstance(r, str):
                    role_names.append(r)
        privileged = any("admin" in rn.lower() or "root" in rn.lower() for rn in role_names)

        unode = await upsert_node(
            db,
            tenant_id=tenant_id,
            external_key=f"{tenant_slug}:scim:user:{uid}",
            node_kind="identity",
            label=label[:200],
            risk_score=86.0 if (privileged and not mfa_enabled) else 68.0 if stale else 38.0,
            internet_exposed=not mfa_enabled,
            attributes={
                "source": "okta_scim_collector",
                "mode": mode,
                "mfa_enabled": mfa_enabled,
                "stale_credential": stale,
                "privileged": privileged,
                "active": bool(user.get("active", True)),
            },
        )
        nodes_upserted += 1

        for rname in role_names:
            rnode = await upsert_node(
                db,
                tenant_id=tenant_id,
                external_key=f"{tenant_slug}:scim:role:{rname.lower()}",
                node_kind="role",
                label=f"IdP Role: {rname}"[:200],
                risk_score=88.0 if privileged else 55.0,
                attributes={"source": "okta_scim_collector", "privileged": privileged},
            )
            await upsert_edge(
                db,
                tenant_id=tenant_id,
                source_id=unode.id,
                target_id=rnode.id,
                edge_kind="CAN_ASSUME",
                weight=0.75 if privileged else 1.0,
                exploitability=0.88 if (privileged and not mfa_enabled) else 0.6,
                evidence={"collector": "okta_scim", "mode": mode},
            )
            nodes_upserted += 1
            edges_upserted += 1

    snap = await capture_snapshot(db, tenant_id)
    await append_audit_event(
        db,
        tenant_id=tenant_id,
        event_type="collector.pulled",
        actor_id=actor_id,
        payload={
            "provider": "okta_scim",
            "mode": mode,
            "users_processed": len(resources),
            "nodes_upserted": nodes_upserted,
            "edges_upserted": edges_upserted,
            "snapshot_sha256": snap.sha256_digest,
        },
    )
    await db.commit()
    return {
        "provider": "okta_scim",
        "mode": mode,
        "users_processed": len(resources),
        "nodes_upserted": nodes_upserted,
        "edges_upserted": edges_upserted,
        "snapshot_sha256": snap.sha256_digest,
    }
