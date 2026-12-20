"""Seed realistic tenants for Enterprise VPC, MSP/vCISO Hub, and Startup AI CISO editions."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.pipeline import run_five_agent_investigation
from app.core.config import Settings
from app.db.models import (
    ApprovalRequest,
    AttackPath,
    DriftFinding,
    Investigation,
    RemediationPatch,
    Tenant,
)
from app.drift.scanner import evaluate_graph_drift
from app.governance.service import append_audit_event
from app.graph.service import capture_snapshot, get_tenant_graph, upsert_edge, upsert_node
from app.patches.synthesizer import synthesize_patch


async def _ensure_tenant(
    db: AsyncSession,
    *,
    slug: str,
    name: str,
    edition: str,
    llm_egress_policy: str,
    parent_msp_id: str | None = None,
) -> tuple[Tenant, bool]:
    res = await db.execute(select(Tenant).where(Tenant.slug == slug))
    existing = res.scalar_one_or_none()
    if existing is not None:
        return existing, False
    tenant = Tenant(
        slug=slug,
        name=name,
        edition=edition,
        llm_egress_policy=llm_egress_policy,
        parent_msp_id=parent_msp_id,
    )
    db.add(tenant)
    await db.flush()
    return tenant, True


async def seed_demo_data(db: AsyncSession, settings: Settings) -> dict[str, Any]:
    """Seed realistic multi-edition demo workspaces idempotently."""
    created_tenants: list[str] = []

    ent, ent_new = await _ensure_tenant(
        db,
        slug="acme-health-vpc",
        name="Acme Health Systems (Enterprise VPC)",
        edition="enterprise_vpc",
        llm_egress_policy="zero_egress",
    )
    msp, msp_new = await _ensure_tenant(
        db,
        slug="vanguard-msp-hub",
        name="Vanguard Cyber MSP / vCISO Hub",
        edition="msp_vciso",
        llm_egress_policy="redacted_cloud",
    )
    child, child_new = await _ensure_tenant(
        db,
        slug="northstar-fintech",
        name="Northstar FinTech (MSP Client)",
        edition="msp_vciso",
        llm_egress_policy="zero_egress",
        parent_msp_id=msp.id,
    )
    startup, startup_new = await _ensure_tenant(
        db,
        slug="launchfast-ai",
        name="LaunchFast AI (Startup AI CISO)",
        edition="startup_saas",
        llm_egress_policy="redacted_cloud",
    )

    for tenant, is_new in [
        (ent, ent_new),
        (msp, msp_new),
        (child, child_new),
        (startup, startup_new),
    ]:
        if not is_new:
            continue
        created_tenants.append(tenant.slug)
        await _populate_tenant_graph(db, settings, tenant)

    await db.commit()
    return {
        "seeded_tenants": created_tenants,
        "total_demo_tenants": 4,
        "message": "Demo workspaces ready."
        if created_tenants
        else "Demo workspaces already seeded.",
    }


async def _populate_tenant_graph(db: AsyncSession, settings: Settings, tenant: Tenant) -> None:
    prefix = tenant.slug
    alert_node = await upsert_node(
        db,
        tenant_id=tenant.id,
        external_key=f"{prefix}:alert:impossible-travel",
        node_kind="alert",
        label="Impossible Travel Login Alert",
        risk_score=86.0,
        internet_exposed=True,
        attributes={"source": "ai-soc-analyst", "sigma": "SIGMA-001"},
    )
    ingress = await upsert_node(
        db,
        tenant_id=tenant.id,
        external_key=f"{prefix}:asset:api-gateway",
        node_kind="asset",
        label="Public API Gateway",
        risk_score=64.0,
        internet_exposed=True,
        attributes={"tls_days_remaining": 10 if tenant.slug == "launchfast-ai" else 65},
    )
    user = await upsert_node(
        db,
        tenant_id=tenant.id,
        external_key=f"{prefix}:identity:svc-deploy",
        node_kind="identity",
        label="ci-deploy-bot (No MFA)",
        risk_score=78.0,
        attributes={"mfa_enabled": False, "privileged": True, "stale_credential": True},
    )
    secret = await upsert_node(
        db,
        tenant_id=tenant.id,
        external_key=f"{prefix}:secret:prod-iam-key",
        node_kind="secret",
        label="PROD_AWS_KEY (.env leak)",
        risk_score=91.0,
        attributes={"in_repo": True},
    )
    role = await upsert_node(
        db,
        tenant_id=tenant.id,
        external_key=f"{prefix}:role:cluster-admin",
        node_kind="role",
        label="ProdClusterAdminRole",
        risk_score=88.0,
        attributes={"wildcard_policy": True},
    )
    bucket = await upsert_node(
        db,
        tenant_id=tenant.id,
        external_key=f"{prefix}:cloud:exports-bucket",
        node_kind="cloud_resource",
        label="customer-exports-s3",
        risk_score=82.0,
        internet_exposed=True,
        attributes={"public_access": True},
    )
    db_store = await upsert_node(
        db,
        tenant_id=tenant.id,
        external_key=f"{prefix}:data:pii-warehouse",
        node_kind="data_store",
        label=(
            "EHR Patient DB (PHI)"
            if tenant.edition == "enterprise_vpc"
            else "Customer PII & Billing DB"
        ),
        risk_score=97.0,
        crown_jewel=True,
        attributes={"contains_pii": True, "encrypted": True},
    )
    ctrl = await upsert_node(
        db,
        tenant_id=tenant.id,
        external_key=f"{prefix}:control:soc2-cc6-1",
        node_kind="control",
        label="SOC 2 CC6.1 / Logical Access",
        risk_score=55.0,
        attributes={"framework": "SOC 2 TSC"},
    )

    await upsert_edge(
        db,
        tenant_id=tenant.id,
        source_id=alert_node.id,
        target_id=user.id,
        edge_kind="TRIGGERED_BY",
        weight=0.8,
        exploitability=0.9,
        evidence={"source": "SIGMA-001"},
    )
    await upsert_edge(
        db,
        tenant_id=tenant.id,
        source_id=ingress.id,
        target_id=secret.id,
        edge_kind="EXPOSES",
        weight=0.9,
        exploitability=0.82,
        evidence={"source": "env-guard-mcp"},
    )
    await upsert_edge(
        db,
        tenant_id=tenant.id,
        source_id=secret.id,
        target_id=role.id,
        edge_kind="CAN_ASSUME",
        weight=0.7,
        exploitability=0.88,
        evidence={"source": "cloud-iam"},
    )
    await upsert_edge(
        db,
        tenant_id=tenant.id,
        source_id=user.id,
        target_id=role.id,
        edge_kind="CAN_ASSUME",
        weight=0.75,
        exploitability=0.85,
        evidence={"source": "ai-it-admin"},
    )
    await upsert_edge(
        db,
        tenant_id=tenant.id,
        source_id=role.id,
        target_id=bucket.id,
        edge_kind="HAS_ACCESS",
        weight=0.8,
        exploitability=0.82,
    )
    await upsert_edge(
        db,
        tenant_id=tenant.id,
        source_id=role.id,
        target_id=db_store.id,
        edge_kind="HAS_ACCESS",
        weight=0.8,
        exploitability=0.9,
    )
    await upsert_edge(
        db,
        tenant_id=tenant.id,
        source_id=bucket.id,
        target_id=db_store.id,
        edge_kind="DEPENDS_ON",
        weight=0.9,
        exploitability=0.78,
    )
    await upsert_edge(
        db,
        tenant_id=tenant.id,
        source_id=role.id,
        target_id=ctrl.id,
        edge_kind="VIOLATES_CONTROL",
        weight=1.0,
        exploitability=0.7,
    )

    await capture_snapshot(db, tenant.id)
    nodes, edges = await get_tenant_graph(db, tenant.id)

    inv_res = await run_five_agent_investigation(
        settings=settings,
        tenant_egress_policy=tenant.llm_egress_policy,
        title=f"Privilege Escalation & Crown-Jewel Exposure ({tenant.name})",
        nodes=nodes,
        edges=edges,
    )
    sim = inv_res["simulation"]
    first_ap_id: str | None = None
    for path_data in sim["attack_paths"][:3]:
        ap = AttackPath(
            tenant_id=tenant.id,
            entry_node_id=path_data["entry_node_id"],
            target_node_id=path_data["target_node_id"],
            composite_score=path_data["composite_score"],
            hop_chain=path_data["hop_chain"],
            choke_points=sim["choke_points"],
        )
        db.add(ap)
        await db.flush()
        if first_ap_id is None:
            first_ap_id = ap.id

    inv = Investigation(
        tenant_id=tenant.id,
        title=f"Privilege Escalation & Crown-Jewel Exposure ({tenant.name})",
        severity=inv_res["severity"],
        status="open",
        attack_path_id=first_ap_id,
        llm_provider_used=inv_res["llm_provider_used"],
        agent_trace=inv_res["agent_trace"],
        cited_evidence=inv_res["cited_evidence"],
    )
    db.add(inv)
    await db.flush()

    raw_drifts = evaluate_graph_drift(nodes, edges)
    first_drift_id: str | None = None
    for d in raw_drifts:
        df = DriftFinding(
            tenant_id=tenant.id,
            domain=d["domain"],
            rule_id=d["rule_id"],
            severity=d["severity"],
            title=d["title"],
            resource_key=d["resource_key"],
            control_codes=d["control_codes"],
            diff_payload=d["diff_payload"],
        )
        db.add(df)
        await db.flush()
        if first_drift_id is None:
            first_drift_id = df.id

    tf_patch = synthesize_patch(
        patch_kind="terraform_hcl",
        title=f"Block public access on {bucket.label}",
        resource_key=bucket.external_key,
        rule_id="BRAIN-IAM-001",
        estimated_risk_reduction_pct=62.5,
    )
    scim_patch = synthesize_patch(
        patch_kind="scim_bulk",
        title=f"Revoke stale privileged identity {user.label}",
        resource_key=user.external_key,
        rule_id="BRAIN-SCIM-002",
        estimated_risk_reduction_pct=50.0,
    )

    for p_data in (tf_patch, scim_patch):
        patch = RemediationPatch(
            tenant_id=tenant.id,
            drift_finding_id=first_drift_id,
            investigation_id=inv.id,
            patch_kind=p_data["patch_kind"],
            title=p_data["title"],
            status="pending_approval",
            unified_diff=p_data["unified_diff"],
            rollback_plan=p_data["rollback_plan"],
            verification_cmd=p_data["verification_cmd"],
            estimated_risk_reduction_pct=p_data["estimated_risk_reduction_pct"],
            safety_verified=p_data["safety_verified"],
            content_sha256=p_data["content_sha256"],
        )
        db.add(patch)
        await db.flush()
        approval = ApprovalRequest(
            tenant_id=tenant.id,
            action_type="dispatch_remediation_patch",
            target_id=patch.id,
            summary=patch.title,
            status="pending",
            requested_by="aegis-brain-planner",
            payload={"patch_kind": patch.patch_kind, "sha256": patch.content_sha256},
        )
        db.add(approval)
        await db.flush()
        patch.approval_id = approval.id

    await append_audit_event(
        db,
        tenant_id=tenant.id,
        event_type="tenant.seeded",
        actor_id="system-seeder",
        payload={"slug": tenant.slug, "edition": tenant.edition, "nodes": len(nodes)},
    )
