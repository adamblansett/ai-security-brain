"""Read-only external pull collectors for GitHub, AWS IAM/S3, Okta SCIM 2.0, GCP, and Azure."""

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

PULL_PROVIDERS = frozenset({"github", "aws_iam", "okta_scim", "gcp", "azure"})

_PROVIDER_ALIASES: dict[str, str] = {
    "github": "github",
    "aws": "aws_iam",
    "aws_iam": "aws_iam",
    "okta": "okta_scim",
    "okta_scim": "okta_scim",
    "gcp": "gcp",
    "gcp_iam": "gcp",
    "azure": "azure",
    "azure_entra": "azure",
    "azure_rbac": "azure",
}

_CREDENTIAL_KEY_BY_PROVIDER: dict[str, str] = {
    "github": "github-collector",
    "aws_iam": "aws-iam-collector",
    "okta_scim": "okta-scim-collector",
    "gcp": "gcp-posture-collector",
    "azure": "azure-posture-collector",
}


def normalize_pull_provider(provider: str) -> str:
    """Resolve canonical pull collector provider name from input or shorthand alias."""
    key = provider.strip().lower()
    return _PROVIDER_ALIASES.get(key, key)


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


_GCP_PRIVILEGED_ROLES = frozenset(
    {
        "roles/owner",
        "roles/editor",
        "roles/iam.securityadmin",
        "roles/iam.serviceaccountadmin",
        "roles/storage.admin",
        "roles/resourcemanager.organizationadmin",
    }
)


def _normalize_gcp_payload(raw: dict[str, Any]) -> tuple[dict[str, Any], int, int]:
    """Normalize GCP Cloud Asset / IAM + GCS bucket payload into canonical IAM snapshot."""
    if any(k in raw for k in ("identities", "roles", "resources")):
        snapshot = {**raw, "provider": "gcp"}
        raw_res = snapshot.get("resources")
        raw_roles = snapshot.get("roles")
        res_list: list[Any] = raw_res if isinstance(raw_res, list) else []
        role_list: list[Any] = raw_roles if isinstance(raw_roles, list) else []
        pub_count = sum(1 for r in res_list if isinstance(r, dict) and r.get("public_access"))
        priv_count = sum(1 for r in role_list if isinstance(r, dict) and r.get("admin"))
        return snapshot, pub_count, priv_count

    identities_map: dict[str, dict[str, Any]] = {}
    roles_map: dict[str, dict[str, Any]] = {}
    resources_list: list[dict[str, Any]] = []
    public_buckets = 0
    privileged_bindings = 0

    raw_buckets = raw.get("buckets") or raw.get("gcs_buckets") or []
    if isinstance(raw_buckets, list):
        for bucket in raw_buckets:
            if not isinstance(bucket, dict):
                continue
            bname = str(bucket.get("name") or bucket.get("id") or "").strip()
            if not bname:
                continue
            iam_members: list[str] = []
            iam_cfg = bucket.get("iam_members") or bucket.get("members") or []
            if isinstance(iam_cfg, list):
                iam_members = [str(m) for m in iam_cfg]
            is_public = bool(
                bucket.get("public_access")
                or bucket.get("publicAccessPrevention") == "inherited"
                and any(m in {"allUsers", "allAuthenticatedUsers"} for m in iam_members)
                or any(m in {"allUsers", "allAuthenticatedUsers"} for m in iam_members)
            )
            if is_public:
                public_buckets += 1
            contains_pii = bool(bucket.get("contains_pii", True))
            resources_list.append(
                {
                    "id": bname,
                    "label": f"gs://{bname}",
                    "resource_type": "gcs_bucket",
                    "public_access": is_public,
                    "contains_pii": contains_pii,
                    "crown_jewel": bool(bucket.get("crown_jewel", contains_pii)),
                }
            )

    resource_ids = [r["id"] for r in resources_list]
    raw_bindings = raw.get("iam_bindings") or raw.get("bindings") or []
    if isinstance(raw_bindings, list):
        for binding in raw_bindings:
            if not isinstance(binding, dict):
                continue
            role_name = str(binding.get("role") or "").strip()
            if not role_name:
                continue
            role_key = role_name.replace("/", "-").replace(".", "-").lower()
            is_priv = role_name.lower() in _GCP_PRIVILEGED_ROLES or "admin" in role_name.lower()
            if is_priv:
                privileged_bindings += 1
            raw_members = binding.get("members")
            members = [str(m) for m in raw_members] if isinstance(raw_members, list) else []
            trust_all = any(m in {"allUsers", "allAuthenticatedUsers"} for m in members)
            roles_map[role_key] = {
                "id": role_key,
                "label": f"GCP IAM {role_name}",
                "admin": is_priv,
                "trust_all_principals": trust_all,
                "resources": resource_ids,
            }
            for member in members:
                if member in {"allUsers", "allAuthenticatedUsers"}:
                    continue
                ident_id = member.split(":", 1)[-1]
                is_sa = member.startswith("serviceAccount:")
                entry = identities_map.setdefault(
                    ident_id,
                    {
                        "id": ident_id,
                        "label": f"gcp:{member}",
                        "mfa_enabled": not is_sa,
                        "stale_credential": bool(binding.get("stale_key", is_sa)),
                        "privileged": is_priv,
                        "roles": [],
                    },
                )
                if is_priv:
                    entry["privileged"] = True
                if role_key not in entry["roles"]:
                    entry["roles"].append(role_key)

    snapshot = {
        "provider": "gcp",
        "identities": list(identities_map.values()),
        "roles": list(roles_map.values()),
        "resources": resources_list,
    }
    return snapshot, public_buckets, privileged_bindings


async def pull_gcp_posture(
    db: AsyncSession,
    *,
    settings: Settings,
    tenant_id: str,
    tenant_slug: str,
    actor_id: str,
    dry_run: bool = False,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Pull read-only GCP Cloud Asset / IAM & GCS public bucket posture into the graph."""
    endpoint, token = await _load_vault_cred(
        db, settings=settings, tenant_id=tenant_id, provider="gcp"
    )
    mode = "dry_run"
    raw_payload: dict[str, Any] = {
        "iam_bindings": [
            {
                "role": "roles/owner",
                "members": ["serviceAccount:sa-terraform-deploy@prod-gcp.iam.gserviceaccount.com"],
                "stale_key": True,
            }
        ],
        "buckets": [
            {
                "name": "prod-customer-exports",
                "iam_members": ["allUsers"],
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
                raw_payload = resp.json()

    snapshot, public_buckets, privileged_bindings = _normalize_gcp_payload(raw_payload)
    result = await ingest_cloud_iam_snapshot(
        db,
        tenant_id=tenant_id,
        tenant_slug=tenant_slug,
        iam_payload=snapshot,
        actor_id=actor_id,
    )
    return {
        "provider": "gcp",
        "mode": mode,
        "public_buckets": public_buckets,
        "privileged_bindings": privileged_bindings,
        **result,
    }


_AZURE_PRIVILEGED_ROLES = frozenset(
    {
        "owner",
        "contributor",
        "user access administrator",
        "global administrator",
        "privileged role administrator",
        "storage blob data owner",
    }
)


def _normalize_azure_payload(raw: dict[str, Any]) -> tuple[dict[str, Any], int, int]:
    """Normalize Azure Entra/RBAC role assignments & Storage Account public blob posture."""
    if any(k in raw for k in ("identities", "roles", "resources")):
        snapshot = {**raw, "provider": "azure"}
        raw_res = snapshot.get("resources")
        raw_roles = snapshot.get("roles")
        res_list: list[Any] = raw_res if isinstance(raw_res, list) else []
        role_list: list[Any] = raw_roles if isinstance(raw_roles, list) else []
        pub_count = sum(1 for r in res_list if isinstance(r, dict) and r.get("public_access"))
        priv_count = sum(1 for r in role_list if isinstance(r, dict) and r.get("admin"))
        return snapshot, pub_count, priv_count

    identities_map: dict[str, dict[str, Any]] = {}
    roles_map: dict[str, dict[str, Any]] = {}
    resources_list: list[dict[str, Any]] = []
    public_storage_accounts = 0
    privileged_assignments = 0

    raw_accounts = raw.get("storage_accounts") or raw.get("storageAccounts") or []
    if isinstance(raw_accounts, list):
        for acct in raw_accounts:
            if not isinstance(acct, dict):
                continue
            name = str(acct.get("name") or acct.get("id") or "").strip()
            if not name:
                continue
            raw_props = acct.get("properties")
            props: dict[str, Any] = raw_props if isinstance(raw_props, dict) else acct
            is_public = bool(
                props.get("allowBlobPublicAccess")
                or props.get("allow_blob_public_access")
                or props.get("public_access")
            )
            if is_public:
                public_storage_accounts += 1
            contains_pii = bool(acct.get("contains_pii", True))
            resources_list.append(
                {
                    "id": name,
                    "label": f"https://{name}.blob.core.windows.net",
                    "resource_type": "azure_blob_storage",
                    "public_access": is_public,
                    "contains_pii": contains_pii,
                    "crown_jewel": bool(acct.get("crown_jewel", contains_pii)),
                }
            )

    resource_ids = [r["id"] for r in resources_list]
    raw_assignments = raw.get("role_assignments") or raw.get("roleAssignments") or []
    if isinstance(raw_assignments, list):
        for item in raw_assignments:
            if not isinstance(item, dict):
                continue
            role_name = str(
                item.get("roleDefinitionName") or item.get("role_name") or item.get("role") or ""
            ).strip()
            principal_id = str(
                item.get("principalName")
                or item.get("principalId")
                or item.get("principal_id")
                or ""
            ).strip()
            if not role_name or not principal_id:
                continue
            role_key = role_name.lower().replace(" ", "-")
            is_priv = role_name.lower() in _AZURE_PRIVILEGED_ROLES or "admin" in role_name.lower()
            if is_priv:
                privileged_assignments += 1
            roles_map[role_key] = {
                "id": role_key,
                "label": f"Azure RBAC {role_name}",
                "admin": is_priv,
                "trust_all_principals": False,
                "resources": resource_ids,
            }
            principal_type = str(item.get("principalType") or item.get("principal_type") or "User")
            default_mfa = principal_type != "ServicePrincipal"
            mfa_enabled = bool(item.get("mfa_enabled", item.get("mfaEnabled", default_mfa)))
            stale = bool(
                item.get("stale_credential", principal_type == "ServicePrincipal")
            )
            entry = identities_map.setdefault(
                principal_id,
                {
                    "id": principal_id,
                    "label": f"azure:{principal_type}:{principal_id}",
                    "mfa_enabled": mfa_enabled,
                    "stale_credential": stale,
                    "privileged": is_priv,
                    "roles": [],
                },
            )
            if is_priv:
                entry["privileged"] = True
            if role_key not in entry["roles"]:
                entry["roles"].append(role_key)

    snapshot = {
        "provider": "azure",
        "identities": list(identities_map.values()),
        "roles": list(roles_map.values()),
        "resources": resources_list,
    }
    return snapshot, public_storage_accounts, privileged_assignments


async def pull_azure_posture(
    db: AsyncSession,
    *,
    settings: Settings,
    tenant_id: str,
    tenant_slug: str,
    actor_id: str,
    dry_run: bool = False,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Pull read-only Azure Entra/RBAC & Storage Account public blob posture into the graph."""
    endpoint, token = await _load_vault_cred(
        db, settings=settings, tenant_id=tenant_id, provider="azure"
    )
    mode = "dry_run"
    raw_payload: dict[str, Any] = {
        "roleAssignments": [
            {
                "principalName": "sp-ci-release-pipeline",
                "principalType": "ServicePrincipal",
                "roleDefinitionName": "Owner",
                "mfaEnabled": False,
            }
        ],
        "storageAccounts": [
            {
                "name": "stprodcustomerblobs",
                "properties": {"allowBlobPublicAccess": True},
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
                raw_payload = resp.json()

    snapshot, public_storage_accounts, privileged_assignments = _normalize_azure_payload(
        raw_payload
    )
    result = await ingest_cloud_iam_snapshot(
        db,
        tenant_id=tenant_id,
        tenant_slug=tenant_slug,
        iam_payload=snapshot,
        actor_id=actor_id,
    )
    return {
        "provider": "azure",
        "mode": mode,
        "public_storage_accounts": public_storage_accounts,
        "privileged_assignments": privileged_assignments,
        **result,
    }

