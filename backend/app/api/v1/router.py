"""FastAPI v1 router exposing all AegisBrain endpoints."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import PlainTextResponse, Response, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.admission.service import evaluate_admission_review, list_admission_policies
from app.agents.pipeline import run_five_agent_investigation
from app.compliance.service import (
    compile_signed_evidence_bundle,
    compute_compliance_posture,
    verify_signed_evidence_bundle,
)
from app.connectors.orchestrator import (
    list_connector_credentials,
    list_connectors,
    sync_connector,
    upsert_connector_credential,
)
from app.connectors.pull_collectors import (
    PULL_PROVIDERS,
    normalize_pull_provider,
    pull_aws_iam,
    pull_azure_posture,
    pull_gcp_posture,
    pull_github_security,
    pull_okta_scim,
)
from app.connectors.scheduler import collector_scheduler
from app.core.config import Settings, get_settings
from app.core.security import (
    ActorContext,
    authorize_tenant_access,
    check_separation_of_duties,
    get_current_actor,
    issue_token,
    require_roles,
)
from app.core.sso import (
    get_public_sso_config,
    mint_sso_session,
    verify_oidc_id_token,
    verify_saml2_assertion,
)
from app.db.models import (
    ApprovalRequest,
    AttackPath,
    AuditEvent,
    DriftFinding,
    DriftPolicy,
    GraphSnapshot,
    Investigation,
    RemediationPatch,
    Tenant,
)
from app.db.session import get_db, set_rls_tenant_context
from app.drift.policies import evaluate_custom_policies, validate_policy_spec
from app.drift.sarif_export import export_findings_to_sarif
from app.drift.scanner import evaluate_graph_drift
from app.governance.service import append_audit_event, verify_audit_chain
from app.graph.service import (
    capture_snapshot,
    get_tenant_graph,
    semantic_search_nodes,
    upsert_edge,
    upsert_node,
)
from app.ingestion.parsers import (
    SIEM_PROVIDERS,
    ingest_cloud_iam_snapshot,
    ingest_sarif_report,
    ingest_siem_alerts,
)
from app.llm.pii import redact_pii_and_secrets
from app.patches.synthesizer import synthesize_patch
from app.realtime.events import (
    dispatch_outbound_alerts,
    event_bus,
    list_alert_channels,
    upsert_alert_channel,
)
from app.reports.executive import (
    build_executive_summary,
    render_executive_csv,
    render_executive_pdf,
)
from app.seed.demo import seed_demo_data
from app.simulation.engine import simulate_attack_paths, simulate_what_if_remediation
from app.webhooks.handler import (
    ingest_alertmanager_webhook,
    ingest_github_security_webhook,
    verify_hmac_sha256,
)

router = APIRouter()


class TokenRequest(BaseModel):
    actor_id: str = Field(min_length=2, max_length=120)
    role: str = Field(default="analyst")
    tenant_id: str | None = None


class SsoExchangeRequest(BaseModel):
    protocol: str = Field(default="oidc")
    id_token: str | None = None
    saml_response: str | None = None
    tenant_id: str | None = None


class TenantCreate(BaseModel):
    slug: str = Field(min_length=2, max_length=80)
    name: str = Field(min_length=2, max_length=160)
    edition: str = Field(default="startup_saas")
    parent_msp_id: str | None = None
    llm_egress_policy: str = Field(default="zero_egress")


class NodeUpsert(BaseModel):
    tenant_id: str
    external_key: str
    node_kind: str
    label: str
    risk_score: float = 0.0
    crown_jewel: bool = False
    internet_exposed: bool = False
    attributes: dict[str, Any] = Field(default_factory=dict)


class EdgeUpsert(BaseModel):
    tenant_id: str
    source_id: str
    target_id: str
    edge_kind: str
    weight: float = 1.0
    exploitability: float = 0.5
    evidence: dict[str, Any] = Field(default_factory=dict)


class SimulateRequest(BaseModel):
    tenant_id: str
    entry_node_id: str | None = None
    max_hops: int = 6
    limit: int = 10


class WhatIfSimulateRequest(BaseModel):
    tenant_id: str
    remove_edge_ids: list[str] = Field(default_factory=list)
    harden_node_ids: list[str] = Field(default_factory=list)
    entry_node_id: str | None = None
    max_hops: int = 6
    limit: int = 10


class SarifIngestRequest(BaseModel):
    tenant_id: str
    repo_name: str | None = None
    target_external_key: str | None = None
    sarif: dict[str, Any]


class CloudIamIngestRequest(BaseModel):
    tenant_id: str
    snapshot: dict[str, Any]


class SiemIngestRequest(BaseModel):
    tenant_id: str
    provider: str = Field(min_length=3, max_length=32)
    payload: dict[str, Any] | list[dict[str, Any]]
    target_external_key: str | None = None


class InvestigationRequest(BaseModel):
    tenant_id: str
    title: str = Field(min_length=3, max_length=240)
    entry_node_id: str | None = None


class DriftScanRequest(BaseModel):
    tenant_id: str


class DriftPolicyCreate(BaseModel):
    tenant_id: str
    rule_id: str = Field(min_length=3, max_length=48)
    domain: str = Field(default="custom_policy", max_length=40)
    severity: str = Field(default="high")
    title: str = Field(min_length=3, max_length=240)
    target_type: str = Field(default="node")
    match_kind: str = Field(min_length=1, max_length=40)
    condition: dict[str, Any]
    control_codes: list[str] = Field(default_factory=list)


class CollectorPullRequest(BaseModel):
    tenant_id: str
    repo_full_name: str = ""
    dry_run: bool = True


class AlertChannelCreate(BaseModel):
    tenant_id: str
    name: str = Field(min_length=2, max_length=80)
    channel_type: str
    webhook_url: str = Field(min_length=8, max_length=400)
    secret_value: str | None = None
    min_severity: str = Field(default="high")


class AlertDispatchRequest(BaseModel):
    tenant_id: str
    title: str = Field(min_length=3, max_length=200)
    severity: str = Field(default="high")
    summary: str = Field(min_length=3, max_length=1000)
    dry_run: bool = True


class PatchSynthesizeRequest(BaseModel):
    tenant_id: str
    patch_kind: str
    title: str
    resource_key: str
    rule_id: str = "BRAIN-MANUAL"
    drift_finding_id: str | None = None
    investigation_id: str | None = None
    estimated_risk_reduction_pct: float = 45.0


class ApprovalDecision(BaseModel):
    decision: str = Field(pattern="^(approved|rejected)$")
    note: str = ""


class PiiRedactRequest(BaseModel):
    text: str


class BundleVerifyRequest(BaseModel):
    bundle: dict[str, Any]


class ConnectorSyncRequest(BaseModel):
    tenant_id: str
    dry_run: bool = False


class ConnectorCredentialRequest(BaseModel):
    tenant_id: str
    api_token: str = Field(min_length=8, max_length=512)
    endpoint_url: str | None = None


async def _require_tenant(
    db: AsyncSession,
    tenant_id: str,
    actor: ActorContext | None = None,
) -> Tenant:
    if actor is not None:
        authorize_tenant_access(actor, tenant_id)
    res = await db.execute(select(Tenant).where(Tenant.id == tenant_id))
    tenant = res.scalar_one_or_none()
    if tenant is None:
        raise HTTPException(status_code=404, detail=f"Tenant not found: {tenant_id}")
    await set_rls_tenant_context(db, tenant.id)
    return tenant


@router.get("/health")
async def health(settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "ai-security-brain",
        "version": settings.app_version,
        "brain_mode": settings.brain_mode,
        "llm_provider": settings.llm_provider,
    }


@router.get("/health/live")
async def health_live() -> dict[str, str]:
    return {"status": "live"}


@router.get("/health/ready")
async def health_ready(db: AsyncSession = Depends(get_db)) -> dict[str, str]:
    await db.execute(text("SELECT 1"))
    return {"status": "ready"}


@router.get("/metrics", response_class=PlainTextResponse)
async def metrics(db: AsyncSession = Depends(get_db)) -> str:
    t_count = len((await db.execute(select(Tenant.id))).scalars().all())
    d_count = len((await db.execute(select(DriftFinding.id))).scalars().all())
    p_count = len((await db.execute(select(RemediationPatch.id))).scalars().all())
    a_count = len(
        (await db.execute(select(ApprovalRequest.id).where(ApprovalRequest.status == "pending")))
        .scalars()
        .all()
    )
    return (
        "# HELP aegisbrain_tenants_total Number of registered tenants\n"
        "# TYPE aegisbrain_tenants_total gauge\n"
        f"aegisbrain_tenants_total {t_count}\n"
        f"aegisbrain_drift_findings_total {d_count}\n"
        f"aegisbrain_patches_total {p_count}\n"
        f"aegisbrain_pending_approvals {a_count}\n"
    )


@router.get("/auth/me")
async def auth_me(actor: ActorContext = Depends(get_current_actor)) -> dict[str, Any]:
    return {"actor_id": actor.actor_id, "role": actor.role, "tenant_id": actor.tenant_id}


@router.post("/auth/token")
async def auth_token(
    req: TokenRequest,
    settings: Settings = Depends(get_settings),
) -> dict[str, str]:
    if settings.app_env == "production":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Self-service token minting is disabled in production.",
        )
    try:
        tok = issue_token(req.actor_id, req.role, settings.auth_secret_key, req.tenant_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"access_token": tok, "token_type": "bearer"}


@router.get("/auth/sso/config")
async def auth_sso_config(settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    """Return non-secret Enterprise OIDC / SAML 2.0 SSO configuration metadata."""
    return get_public_sso_config(settings)


@router.post("/auth/sso/exchange")
async def auth_sso_exchange(
    req: SsoExchangeRequest,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Exchange a verified OIDC RS256/ES256 ID token or SAML 2.0 assertion for a session JWT."""
    if not settings.sso_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Enterprise SSO is disabled (set SSO_ENABLED=true to enable).",
        )

    proto = req.protocol.strip().lower()
    if proto == "oidc":
        if not req.id_token:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Field 'id_token' is required for OIDC SSO exchange.",
            )
        identity = await verify_oidc_id_token(req.id_token, settings)
    elif proto in {"saml", "saml2"}:
        if not req.saml_response:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Field 'saml_response' is required for SAML 2.0 SSO exchange.",
            )
        identity = verify_saml2_assertion(req.saml_response, settings)
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported SSO protocol '{proto}'. Expected: ['oidc', 'saml2']",
        )

    session = mint_sso_session(identity, settings, requested_tenant_id=req.tenant_id)
    effective_tid = session.get("tenant_id")
    if effective_tid:
        tenant = (
            await db.execute(select(Tenant).where(Tenant.id == effective_tid))
        ).scalar_one_or_none()
        if tenant is None:
            raise HTTPException(status_code=404, detail=f"Tenant not found: {effective_tid}")
        await set_rls_tenant_context(db, tenant.id)
        await append_audit_event(
            db,
            tenant_id=tenant.id,
            event_type="auth.sso_exchange",
            actor_id=identity.actor_id,
            payload={
                "protocol": identity.protocol,
                "role": identity.role,
                "issuer": identity.issuer,
                "group_count": len(identity.groups),
            },
        )
        await db.commit()
    return session


@router.post("/seed/demo")
async def seed_demo(
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return await seed_demo_data(db, settings)


@router.get("/tenants")
async def list_tenants(db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    rows = (await db.execute(select(Tenant).order_by(Tenant.created_at.asc()))).scalars().all()
    return [
        {
            "id": t.id,
            "slug": t.slug,
            "name": t.name,
            "edition": t.edition,
            "parent_msp_id": t.parent_msp_id,
            "llm_egress_policy": t.llm_egress_policy,
        }
        for t in rows
    ]


@router.post("/tenants", status_code=201)
async def create_tenant(
    req: TenantCreate,
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(require_roles("msp_admin", "platform_admin")),
) -> dict[str, Any]:
    existing = (
        await db.execute(select(Tenant).where(Tenant.slug == req.slug))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=409, detail="Tenant slug already exists")
    tenant = Tenant(
        slug=req.slug,
        name=req.name,
        edition=req.edition,
        parent_msp_id=req.parent_msp_id,
        llm_egress_policy=req.llm_egress_policy,
    )
    db.add(tenant)
    await db.flush()
    await set_rls_tenant_context(db, tenant.id)
    await append_audit_event(
        db,
        tenant_id=tenant.id,
        event_type="tenant.created",
        actor_id=actor.actor_id,
        payload={"slug": tenant.slug, "edition": tenant.edition},
    )
    await db.commit()
    return {
        "id": tenant.id,
        "slug": tenant.slug,
        "name": tenant.name,
        "edition": tenant.edition,
        "llm_egress_policy": tenant.llm_egress_policy,
    }


@router.get("/tenants/msp-rollup")
async def msp_rollup(
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(require_roles("msp_admin", "platform_admin")),
) -> dict[str, Any]:
    stmt = select(Tenant).order_by(Tenant.name.asc())
    if actor.tenant_id and actor.tenant_id != "*":
        stmt = stmt.where(Tenant.id == actor.tenant_id)
    tenants = (await db.execute(stmt)).scalars().all()
    items: list[dict[str, Any]] = []
    for t in tenants:
        await set_rls_tenant_context(db, t.id)
        drifts = list(
            (await db.execute(select(DriftFinding).where(DriftFinding.tenant_id == t.id)))
            .scalars()
            .all()
        )
        pending = len(
            (
                await db.execute(
                    select(ApprovalRequest.id).where(
                        ApprovalRequest.tenant_id == t.id, ApprovalRequest.status == "pending"
                    )
                )
            )
            .scalars()
            .all()
        )
        posture = compute_compliance_posture(drifts)
        critical_drifts = sum(1 for d in drifts if d.severity == "critical" and d.status == "open")
        items.append(
            {
                "tenant_id": t.id,
                "slug": t.slug,
                "name": t.name,
                "edition": t.edition,
                "llm_egress_policy": t.llm_egress_policy,
                "open_drifts": sum(1 for d in drifts if d.status == "open"),
                "critical_drifts": critical_drifts,
                "pending_approvals": pending,
                "compliance_readiness_pct": posture["overall_readiness_pct"],
            }
        )
    return {"tenant_count": len(items), "clients": items}


@router.get("/overview")
async def overview(
    tenant_id: str = Query(...),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
    actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    tenant = await _require_tenant(db, tenant_id, actor)
    nodes, edges = await get_tenant_graph(db, tenant_id)
    sim = simulate_attack_paths(nodes, edges, limit=5)
    drifts = list(
        (await db.execute(select(DriftFinding).where(DriftFinding.tenant_id == tenant_id)))
        .scalars()
        .all()
    )
    patches = list(
        (await db.execute(select(RemediationPatch).where(RemediationPatch.tenant_id == tenant_id)))
        .scalars()
        .all()
    )
    approvals = list(
        (
            await db.execute(
                select(ApprovalRequest).where(
                    ApprovalRequest.tenant_id == tenant_id, ApprovalRequest.status == "pending"
                )
            )
        )
        .scalars()
        .all()
    )
    posture = compute_compliance_posture(drifts)
    audit_status = await verify_audit_chain(db, tenant_id=tenant_id)
    return {
        "tenant": {
            "id": tenant.id,
            "slug": tenant.slug,
            "name": tenant.name,
            "edition": tenant.edition,
            "llm_egress_policy": tenant.llm_egress_policy,
        },
        "brain_mode": settings.brain_mode,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "crown_jewel_count": sum(1 for n in nodes if n.crown_jewel),
        "attack_paths_found": sim["paths_found"],
        "peak_attack_score": sim["max_score"],
        "top_choke_points": sim["choke_points"][:3],
        "open_drifts": sum(1 for d in drifts if d.status == "open"),
        "staged_patches": len(patches),
        "pending_approvals": len(approvals),
        "compliance_readiness_pct": posture["overall_readiness_pct"],
        "audit_chain_valid": audit_status["valid"],
    }


@router.get("/graph")
async def get_graph(
    tenant_id: str = Query(...),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    await _require_tenant(db, tenant_id, actor)
    nodes, edges = await get_tenant_graph(db, tenant_id)
    return {
        "nodes": [
            {
                "id": n.id,
                "external_key": n.external_key,
                "node_kind": n.node_kind,
                "label": n.label,
                "risk_score": n.risk_score,
                "crown_jewel": n.crown_jewel,
                "internet_exposed": n.internet_exposed,
                "attributes": n.attributes,
            }
            for n in nodes
        ],
        "edges": [
            {
                "id": e.id,
                "source_id": e.source_id,
                "target_id": e.target_id,
                "edge_kind": e.edge_kind,
                "weight": e.weight,
                "exploitability": e.exploitability,
                "evidence": e.evidence,
            }
            for e in edges
        ],
    }


@router.post("/graph/nodes", status_code=201)
async def create_node(
    req: NodeUpsert,
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(
        require_roles("analyst", "sec_approver", "msp_admin", "platform_admin")
    ),
) -> dict[str, Any]:
    await _require_tenant(db, req.tenant_id, actor)
    try:
        node = await upsert_node(
            db,
            tenant_id=req.tenant_id,
            external_key=req.external_key,
            node_kind=req.node_kind,
            label=req.label,
            risk_score=req.risk_score,
            crown_jewel=req.crown_jewel,
            internet_exposed=req.internet_exposed,
            attributes=req.attributes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await capture_snapshot(db, req.tenant_id)
    await append_audit_event(
        db,
        tenant_id=req.tenant_id,
        event_type="graph.node_upserted",
        actor_id=actor.actor_id,
        payload={"node_id": node.id, "external_key": node.external_key},
    )
    await db.commit()
    return {"id": node.id, "external_key": node.external_key, "node_kind": node.node_kind}


@router.post("/graph/edges", status_code=201)
async def create_edge(
    req: EdgeUpsert,
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(
        require_roles("analyst", "sec_approver", "msp_admin", "platform_admin")
    ),
) -> dict[str, Any]:
    await _require_tenant(db, req.tenant_id, actor)
    try:
        edge = await upsert_edge(
            db,
            tenant_id=req.tenant_id,
            source_id=req.source_id,
            target_id=req.target_id,
            edge_kind=req.edge_kind,
            weight=req.weight,
            exploitability=req.exploitability,
            evidence=req.evidence,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await append_audit_event(
        db,
        tenant_id=req.tenant_id,
        event_type="graph.edge_upserted",
        actor_id=actor.actor_id,
        payload={"edge_id": edge.id, "edge_kind": edge.edge_kind},
    )
    await db.commit()
    return {"id": edge.id, "edge_kind": edge.edge_kind}


@router.get("/graph/search")
async def search_graph(
    tenant_id: str = Query(...),
    q: str = Query(..., min_length=1),
    limit: int = Query(8, ge=1, le=50),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    await _require_tenant(db, tenant_id, actor)
    results = await semantic_search_nodes(db, tenant_id, q, limit=limit)
    return {"query": q, "results": results}


@router.post("/attack-paths/simulate")
async def run_simulation(
    req: SimulateRequest,
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    await _require_tenant(db, req.tenant_id, actor)
    nodes, edges = await get_tenant_graph(db, req.tenant_id)
    sim = simulate_attack_paths(
        nodes, edges, entry_node_id=req.entry_node_id, max_hops=req.max_hops, limit=req.limit
    )
    for p in sim["attack_paths"][:5]:
        db.add(
            AttackPath(
                tenant_id=req.tenant_id,
                entry_node_id=p["entry_node_id"],
                target_node_id=p["target_node_id"],
                composite_score=p["composite_score"],
                hop_chain=p["hop_chain"],
                choke_points=sim["choke_points"],
            )
        )
    await db.commit()
    return sim


@router.post("/attack-paths/what-if")
async def run_what_if_simulation(
    req: WhatIfSimulateRequest,
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    """Counterfactual What-If simulation quantifying blast-radius drop for proposed mitigations."""
    await _require_tenant(db, req.tenant_id, actor)
    nodes, edges = await get_tenant_graph(db, req.tenant_id)
    return simulate_what_if_remediation(
        nodes,
        edges,
        remove_edge_ids=req.remove_edge_ids,
        harden_node_ids=req.harden_node_ids,
        entry_node_id=req.entry_node_id,
        max_hops=req.max_hops,
        limit=req.limit,
    )


@router.get("/attack-paths")
async def list_attack_paths(
    tenant_id: str = Query(...),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    await _require_tenant(db, tenant_id, actor)
    rows = (
        (
            await db.execute(
                select(AttackPath)
                .where(AttackPath.tenant_id == tenant_id)
                .order_by(AttackPath.composite_score.desc())
                .limit(20)
            )
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": ap.id,
            "entry_node_id": ap.entry_node_id,
            "target_node_id": ap.target_node_id,
            "composite_score": ap.composite_score,
            "hop_chain": ap.hop_chain,
            "choke_points": ap.choke_points,
        }
        for ap in rows
    ]


@router.get("/investigations")
async def list_investigations(
    tenant_id: str = Query(...),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    await _require_tenant(db, tenant_id, actor)
    rows = (
        (
            await db.execute(
                select(Investigation)
                .where(Investigation.tenant_id == tenant_id)
                .order_by(Investigation.created_at.desc())
            )
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": inv.id,
            "title": inv.title,
            "severity": inv.severity,
            "status": inv.status,
            "llm_provider_used": inv.llm_provider_used,
            "agent_trace": inv.agent_trace,
            "cited_evidence": inv.cited_evidence,
        }
        for inv in rows
    ]


@router.post("/investigations/run", status_code=201)
async def run_investigation(
    req: InvestigationRequest,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
    actor: ActorContext = Depends(
        require_roles("analyst", "sec_approver", "msp_admin", "platform_admin")
    ),
) -> dict[str, Any]:
    tenant = await _require_tenant(db, req.tenant_id, actor)
    nodes, edges = await get_tenant_graph(db, req.tenant_id)
    result = await run_five_agent_investigation(
        settings=settings,
        tenant_egress_policy=tenant.llm_egress_policy,
        title=req.title,
        nodes=nodes,
        edges=edges,
        entry_node_id=req.entry_node_id,
    )
    inv = Investigation(
        tenant_id=req.tenant_id,
        title=req.title,
        severity=result["severity"],
        status="open",
        llm_provider_used=result["llm_provider_used"],
        agent_trace=result["agent_trace"],
        cited_evidence=result["cited_evidence"],
    )
    db.add(inv)
    await db.flush()
    await append_audit_event(
        db,
        tenant_id=req.tenant_id,
        event_type="investigation.completed",
        actor_id=actor.actor_id,
        payload={
            "investigation_id": inv.id,
            "evidence_hash": result["cited_evidence"]["evidence_hash"],
        },
    )
    await db.commit()
    return {
        "id": inv.id,
        "title": inv.title,
        "severity": inv.severity,
        "llm_provider_used": inv.llm_provider_used,
        "agent_trace": inv.agent_trace,
        "cited_evidence": inv.cited_evidence,
    }


@router.post("/drift/scan")
async def run_drift_scan(
    req: DriftScanRequest,
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(
        require_roles("analyst", "sec_approver", "msp_admin", "platform_admin")
    ),
) -> dict[str, Any]:
    await _require_tenant(db, req.tenant_id, actor)
    nodes, edges = await get_tenant_graph(db, req.tenant_id)
    custom_policies = list(
        (
            await db.execute(
                select(DriftPolicy).where(
                    DriftPolicy.tenant_id == req.tenant_id, DriftPolicy.enabled.is_(True)
                )
            )
        )
        .scalars()
        .all()
    )
    raw = evaluate_graph_drift(nodes, edges) + evaluate_custom_policies(
        nodes, edges, custom_policies
    )
    created: list[dict[str, Any]] = []
    for d in raw:
        df = DriftFinding(
            tenant_id=req.tenant_id,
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
        created.append({"id": df.id, **d})
    await append_audit_event(
        db,
        tenant_id=req.tenant_id,
        event_type="drift.scanned",
        actor_id=actor.actor_id,
        payload={
            "findings_count": len(created),
            "custom_policies_evaluated": len(custom_policies),
        },
    )
    await db.commit()
    event_bus.publish(
        req.tenant_id,
        "drift.scanned",
        {"findings_count": len(created), "custom_policies_evaluated": len(custom_policies)},
    )
    return {
        "findings_count": len(created),
        "custom_policies_evaluated": len(custom_policies),
        "findings": created,
    }


@router.get("/drift/findings")
async def list_drift_findings(
    tenant_id: str = Query(...),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    await _require_tenant(db, tenant_id, actor)
    rows = (
        (
            await db.execute(
                select(DriftFinding)
                .where(DriftFinding.tenant_id == tenant_id)
                .order_by(DriftFinding.detected_at.desc())
            )
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": d.id,
            "domain": d.domain,
            "rule_id": d.rule_id,
            "severity": d.severity,
            "title": d.title,
            "resource_key": d.resource_key,
            "control_codes": d.control_codes,
            "status": d.status,
            "diff_payload": d.diff_payload,
        }
        for d in rows
    ]


@router.get("/patches")
async def list_patches(
    tenant_id: str = Query(...),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    await _require_tenant(db, tenant_id, actor)
    rows = (
        (
            await db.execute(
                select(RemediationPatch)
                .where(RemediationPatch.tenant_id == tenant_id)
                .order_by(RemediationPatch.created_at.desc())
            )
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": p.id,
            "patch_kind": p.patch_kind,
            "title": p.title,
            "status": p.status,
            "unified_diff": p.unified_diff,
            "rollback_plan": p.rollback_plan,
            "verification_cmd": p.verification_cmd,
            "estimated_risk_reduction_pct": p.estimated_risk_reduction_pct,
            "safety_verified": p.safety_verified,
            "content_sha256": p.content_sha256,
            "approval_id": p.approval_id,
        }
        for p in rows
    ]


@router.post("/patches/synthesize", status_code=201)
async def create_patch(
    req: PatchSynthesizeRequest,
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(
        require_roles("analyst", "sec_approver", "msp_admin", "platform_admin")
    ),
) -> dict[str, Any]:
    await _require_tenant(db, req.tenant_id, actor)
    try:
        synthesized = synthesize_patch(
            patch_kind=req.patch_kind,
            title=req.title,
            resource_key=req.resource_key,
            rule_id=req.rule_id,
            estimated_risk_reduction_pct=req.estimated_risk_reduction_pct,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    patch = RemediationPatch(
        tenant_id=req.tenant_id,
        drift_finding_id=req.drift_finding_id,
        investigation_id=req.investigation_id,
        status="pending_approval",
        **synthesized,
    )
    db.add(patch)
    await db.flush()
    approval = ApprovalRequest(
        tenant_id=req.tenant_id,
        action_type="dispatch_remediation_patch",
        target_id=patch.id,
        summary=patch.title,
        status="pending",
        requested_by=actor.actor_id,
        payload={"patch_kind": patch.patch_kind, "sha256": patch.content_sha256},
    )
    db.add(approval)
    await db.flush()
    patch.approval_id = approval.id

    await append_audit_event(
        db,
        tenant_id=req.tenant_id,
        event_type="patch.staged",
        actor_id=actor.actor_id,
        payload={"patch_id": patch.id, "approval_id": approval.id},
    )
    await db.commit()
    return {"id": patch.id, "approval_id": approval.id, "status": patch.status, **synthesized}


@router.post("/patches/{patch_id}/dispatch")
async def dispatch_patch(
    patch_id: str,
    tenant_id: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(require_roles("sec_approver", "msp_admin", "platform_admin")),
) -> dict[str, Any]:
    """Dispatch a dry-run patch ONLY after HITL approval (returns HTTP 409 otherwise)."""
    scoped_tid = tenant_id or (
        actor.tenant_id if actor.tenant_id and actor.tenant_id != "*" else None
    )
    if scoped_tid:
        await _require_tenant(db, scoped_tid, actor)
    patch = (
        await db.execute(select(RemediationPatch).where(RemediationPatch.id == patch_id))
    ).scalar_one_or_none()
    if patch is None:
        raise HTTPException(status_code=404, detail="Patch not found")
    authorize_tenant_access(actor, patch.tenant_id)
    await set_rls_tenant_context(db, patch.tenant_id)
    if patch.status != "approved":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"HITL approval required before dispatching patch {patch.id} "
                f"(current status: {patch.status}, approval_id: {patch.approval_id})."
            ),
        )
    patch.status = "dispatched_dry_run"
    await append_audit_event(
        db,
        tenant_id=patch.tenant_id,
        event_type="patch.dispatched_dry_run",
        actor_id=actor.actor_id,
        payload={"patch_id": patch.id, "sha256": patch.content_sha256},
    )
    await db.commit()
    return {
        "id": patch.id,
        "status": patch.status,
        "execution_mode": "dry_run_export_only",
        "content_sha256": patch.content_sha256,
    }


@router.get("/approvals")
async def list_approvals(
    tenant_id: str = Query(...),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    await _require_tenant(db, tenant_id, actor)
    rows = (
        (
            await db.execute(
                select(ApprovalRequest)
                .where(ApprovalRequest.tenant_id == tenant_id)
                .order_by(ApprovalRequest.created_at.desc())
            )
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": a.id,
            "action_type": a.action_type,
            "target_id": a.target_id,
            "summary": a.summary,
            "status": a.status,
            "requested_by": a.requested_by,
            "decided_by": a.decided_by,
            "decision_note": a.decision_note,
            "payload": a.payload,
        }
        for a in rows
    ]


@router.post("/approvals/{approval_id}/decide")
async def decide_approval(
    approval_id: str,
    req: ApprovalDecision,
    tenant_id: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
    actor: ActorContext = Depends(require_roles("sec_approver", "msp_admin", "platform_admin")),
) -> dict[str, Any]:
    scoped_tid = tenant_id or (
        actor.tenant_id if actor.tenant_id and actor.tenant_id != "*" else None
    )
    if scoped_tid:
        await _require_tenant(db, scoped_tid, actor)
    approval = (
        await db.execute(select(ApprovalRequest).where(ApprovalRequest.id == approval_id))
    ).scalar_one_or_none()
    if approval is None:
        raise HTTPException(status_code=404, detail="Approval request not found")
    authorize_tenant_access(actor, approval.tenant_id)
    await set_rls_tenant_context(db, approval.tenant_id)
    if approval.status != "pending":
        raise HTTPException(status_code=409, detail=f"Approval already decided: {approval.status}")

    check_separation_of_duties(
        approval.requested_by, actor.actor_id, settings.enforce_separation_of_duties
    )

    approval.status = req.decision
    approval.decided_by = actor.actor_id
    approval.decision_note = req.note
    approval.decided_at = datetime.now(UTC)

    patch = (
        await db.execute(select(RemediationPatch).where(RemediationPatch.id == approval.target_id))
    ).scalar_one_or_none()
    if patch is not None:
        patch.status = "approved" if req.decision == "approved" else "rejected"

    await append_audit_event(
        db,
        tenant_id=approval.tenant_id,
        event_type=f"approval.{req.decision}",
        actor_id=actor.actor_id,
        payload={"approval_id": approval.id, "target_id": approval.target_id},
    )
    await db.commit()
    return {"id": approval.id, "status": approval.status, "decided_by": approval.decided_by}


@router.get("/compliance/posture")
async def compliance_posture(
    tenant_id: str = Query(...),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    await _require_tenant(db, tenant_id, actor)
    drifts = list(
        (await db.execute(select(DriftFinding).where(DriftFinding.tenant_id == tenant_id)))
        .scalars()
        .all()
    )
    return compute_compliance_posture(drifts)


@router.post("/compliance/evidence-bundle")
async def evidence_bundle(
    tenant_id: str = Query(...),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
    actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    tenant = await _require_tenant(db, tenant_id, actor)
    drifts = list(
        (await db.execute(select(DriftFinding).where(DriftFinding.tenant_id == tenant_id)))
        .scalars()
        .all()
    )
    posture = compute_compliance_posture(drifts)
    snap = (
        await db.execute(
            select(GraphSnapshot)
            .where(GraphSnapshot.tenant_id == tenant_id)
            .order_by(GraphSnapshot.captured_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    graph_digest = (
        snap.sha256_digest if snap else (await capture_snapshot(db, tenant_id)).sha256_digest
    )
    audit = await verify_audit_chain(db, tenant_id=tenant_id)
    await db.commit()
    return compile_signed_evidence_bundle(
        tenant_slug=tenant.slug,
        posture=posture,
        graph_digest=graph_digest,
        audit_head_hash=audit["head_hash"],
        signing_secret=settings.auth_secret_key,
    )


@router.post("/compliance/evidence-bundle/verify")
async def verify_bundle(
    req: BundleVerifyRequest,
    settings: Settings = Depends(get_settings),
) -> dict[str, bool]:
    return {"valid": verify_signed_evidence_bundle(req.bundle, settings.auth_secret_key)}


@router.get("/connectors")
async def connectors(settings: Settings = Depends(get_settings)) -> list[dict[str, Any]]:
    return list_connectors(settings)


@router.get("/connectors/credentials")
async def get_connector_credentials(
    tenant_id: str = Query(...),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(
        require_roles("analyst", "sec_approver", "msp_admin", "platform_admin")
    ),
) -> list[dict[str, Any]]:
    await _require_tenant(db, tenant_id, actor)
    return await list_connector_credentials(db, tenant_id)


@router.post("/connectors/{connector_name}/credentials", status_code=201)
async def save_connector_credential(
    connector_name: str,
    req: ConnectorCredentialRequest,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
    actor: ActorContext = Depends(require_roles("sec_approver", "msp_admin", "platform_admin")),
) -> dict[str, Any]:
    tenant = await _require_tenant(db, req.tenant_id, actor)
    try:
        return await upsert_connector_credential(
            db,
            settings=settings,
            tenant_id=tenant.id,
            connector_name=connector_name,
            api_token=req.api_token,
            endpoint_url=req.endpoint_url,
            actor_id=actor.actor_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/connectors/{connector_name}/sync")
async def connector_sync(
    connector_name: str,
    req: ConnectorSyncRequest,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
    actor: ActorContext = Depends(
        require_roles("analyst", "sec_approver", "msp_admin", "platform_admin")
    ),
) -> dict[str, Any]:
    tenant = await _require_tenant(db, req.tenant_id, actor)
    try:
        return await sync_connector(
            db,
            settings=settings,
            tenant_id=tenant.id,
            tenant_slug=tenant.slug,
            connector_name=connector_name,
            actor_id=actor.actor_id,
            dry_run=req.dry_run,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/ingest/sarif")
async def ingest_sarif(
    req: SarifIngestRequest,
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(
        require_roles("analyst", "sec_approver", "msp_admin", "platform_admin")
    ),
) -> dict[str, Any]:
    tenant = await _require_tenant(db, req.tenant_id, actor)
    try:
        res = await ingest_sarif_report(
            db,
            tenant_id=tenant.id,
            tenant_slug=tenant.slug,
            sarif_payload=req.sarif,
            repo_name=req.repo_name,
            target_external_key=req.target_external_key,
            actor_id=actor.actor_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    event_bus.publish(tenant.id, "ingest.sarif", res)
    return res


@router.post("/ingest/cloud-iam")
async def ingest_cloud_iam(
    req: CloudIamIngestRequest,
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(
        require_roles("analyst", "sec_approver", "msp_admin", "platform_admin")
    ),
) -> dict[str, Any]:
    tenant = await _require_tenant(db, req.tenant_id, actor)
    try:
        res = await ingest_cloud_iam_snapshot(
            db,
            tenant_id=tenant.id,
            tenant_slug=tenant.slug,
            iam_payload=req.snapshot,
            actor_id=actor.actor_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    event_bus.publish(tenant.id, "ingest.cloud_iam", res)
    return res


@router.post("/ingest/siem")
async def ingest_siem(
    req: SiemIngestRequest,
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(
        require_roles("analyst", "sec_approver", "msp_admin", "platform_admin")
    ),
) -> dict[str, Any]:
    """Ingest Splunk HEC, Elastic ECS, or Microsoft Sentinel SIEM alerts into the graph."""
    prov = req.provider.strip().lower()
    if prov not in SIEM_PROVIDERS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported SIEM provider '{prov}'. Expected: {sorted(SIEM_PROVIDERS)}",
        )
    tenant = await _require_tenant(db, req.tenant_id, actor)
    try:
        res = await ingest_siem_alerts(
            db,
            tenant_id=tenant.id,
            tenant_slug=tenant.slug,
            provider=prov,
            siem_payload=req.payload,
            target_external_key=req.target_external_key,
            actor_id=actor.actor_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    event_bus.publish(tenant.id, "ingest.siem", res)
    return res


@router.post("/collectors/{provider}/pull")
async def pull_external_collector(
    provider: str,
    req: CollectorPullRequest,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
    actor: ActorContext = Depends(
        require_roles("analyst", "sec_approver", "msp_admin", "platform_admin")
    ),
) -> dict[str, Any]:
    """Trigger a read-only external pull collector (github, aws_iam, okta_scim, gcp, azure)."""
    prov = normalize_pull_provider(provider)
    if prov not in PULL_PROVIDERS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported pull collector '{prov}'. Expected: {sorted(PULL_PROVIDERS)}",
        )
    tenant = await _require_tenant(db, req.tenant_id, actor)
    try:
        if prov == "github":
            res = await pull_github_security(
                db,
                settings=settings,
                tenant_id=tenant.id,
                tenant_slug=tenant.slug,
                repo_full_name=req.repo_full_name,
                actor_id=actor.actor_id,
                dry_run=req.dry_run,
            )
        elif prov == "aws_iam":
            res = await pull_aws_iam(
                db,
                settings=settings,
                tenant_id=tenant.id,
                tenant_slug=tenant.slug,
                actor_id=actor.actor_id,
                dry_run=req.dry_run,
            )
        elif prov == "gcp":
            res = await pull_gcp_posture(
                db,
                settings=settings,
                tenant_id=tenant.id,
                tenant_slug=tenant.slug,
                actor_id=actor.actor_id,
                dry_run=req.dry_run,
            )
        elif prov == "azure":
            res = await pull_azure_posture(
                db,
                settings=settings,
                tenant_id=tenant.id,
                tenant_slug=tenant.slug,
                actor_id=actor.actor_id,
                dry_run=req.dry_run,
            )
        else:
            res = await pull_okta_scim(
                db,
                settings=settings,
                tenant_id=tenant.id,
                tenant_slug=tenant.slug,
                actor_id=actor.actor_id,
                dry_run=req.dry_run,
            )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    event_bus.publish(tenant.id, "collector.pulled", res)
    return res


@router.get("/policies")
async def list_policies(
    tenant_id: str = Query(...),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    await _require_tenant(db, tenant_id, actor)
    rows = (
        (
            await db.execute(
                select(DriftPolicy)
                .where(DriftPolicy.tenant_id == tenant_id)
                .order_by(DriftPolicy.rule_id.asc())
            )
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": p.id,
            "rule_id": p.rule_id,
            "domain": p.domain,
            "severity": p.severity,
            "title": p.title,
            "target_type": p.target_type,
            "match_kind": p.match_kind,
            "condition": p.condition,
            "control_codes": p.control_codes,
            "enabled": p.enabled,
            "created_by": p.created_by,
        }
        for p in rows
    ]


@router.post("/policies", status_code=201)
async def create_policy(
    req: DriftPolicyCreate,
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(
        require_roles("analyst", "sec_approver", "msp_admin", "platform_admin")
    ),
) -> dict[str, Any]:
    await _require_tenant(db, req.tenant_id, actor)
    try:
        validate_policy_spec(
            target_type=req.target_type,
            severity=req.severity,
            match_kind=req.match_kind,
            condition=req.condition,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    existing = (
        await db.execute(
            select(DriftPolicy).where(
                DriftPolicy.tenant_id == req.tenant_id, DriftPolicy.rule_id == req.rule_id
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=409, detail=f"Policy rule_id already exists: {req.rule_id}")

    policy = DriftPolicy(
        tenant_id=req.tenant_id,
        rule_id=req.rule_id,
        domain=req.domain,
        severity=req.severity,
        title=req.title,
        target_type=req.target_type,
        match_kind=req.match_kind,
        condition=req.condition,
        control_codes=req.control_codes,
        enabled=True,
        created_by=actor.actor_id,
    )
    db.add(policy)
    await db.flush()
    await append_audit_event(
        db,
        tenant_id=req.tenant_id,
        event_type="policy.created",
        actor_id=actor.actor_id,
        payload={"policy_id": policy.id, "rule_id": policy.rule_id},
    )
    await db.commit()
    event_bus.publish(req.tenant_id, "policy.created", {"rule_id": policy.rule_id})
    return {
        "id": policy.id,
        "rule_id": policy.rule_id,
        "domain": policy.domain,
        "severity": policy.severity,
        "title": policy.title,
        "target_type": policy.target_type,
        "match_kind": policy.match_kind,
        "condition": policy.condition,
        "control_codes": policy.control_codes,
        "enabled": policy.enabled,
    }


@router.delete("/policies/{policy_id}")
async def delete_policy(
    policy_id: str,
    tenant_id: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(require_roles("sec_approver", "msp_admin", "platform_admin")),
) -> dict[str, str]:
    scoped_tid = tenant_id or (
        actor.tenant_id if actor.tenant_id and actor.tenant_id != "*" else None
    )
    if scoped_tid:
        await _require_tenant(db, scoped_tid, actor)
    policy = (
        await db.execute(select(DriftPolicy).where(DriftPolicy.id == policy_id))
    ).scalar_one_or_none()
    if policy is None:
        raise HTTPException(status_code=404, detail="Policy not found")
    authorize_tenant_access(actor, policy.tenant_id)
    await set_rls_tenant_context(db, policy.tenant_id)
    pol_tenant_id = policy.tenant_id
    rule_id = policy.rule_id
    await db.delete(policy)
    await append_audit_event(
        db,
        tenant_id=pol_tenant_id,
        event_type="policy.deleted",
        actor_id=actor.actor_id,
        payload={"policy_id": policy_id, "rule_id": rule_id},
    )
    await db.commit()
    return {"deleted": policy_id, "rule_id": rule_id}


@router.get("/export/sarif")
async def export_sarif(
    tenant_id: str = Query(...),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
    actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    """Export open drift findings & reachable attack paths as SARIF 2.1.0 for CI / Code Scanning."""
    tenant = await _require_tenant(db, tenant_id, actor)
    findings = list(
        (await db.execute(select(DriftFinding).where(DriftFinding.tenant_id == tenant_id)))
        .scalars()
        .all()
    )
    nodes, edges = await get_tenant_graph(db, tenant_id)
    sim = simulate_attack_paths(nodes, edges, limit=10)
    return export_findings_to_sarif(
        tenant_slug=tenant.slug,
        findings=findings,
        attack_paths=sim["attack_paths"],
        app_version=settings.app_version,
    )


@router.get("/events/stream")
async def stream_events(
    tenant_id: str = Query(...),
    max_events: int | None = Query(None, ge=1, le=50),
    replay_recent: bool = Query(True),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> StreamingResponse:
    """Real-time Server-Sent Events (SSE) stream of tenant security brain activity."""
    await _require_tenant(db, tenant_id, actor)
    return StreamingResponse(
        event_bus.subscribe(
            tenant_id,
            replay_recent=replay_recent,
            max_events=max_events,
        ),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.get("/events/recent")
async def recent_events(
    tenant_id: str = Query(...),
    limit: int = Query(20, ge=1, le=50),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    await _require_tenant(db, tenant_id, actor)
    return {"tenant_id": tenant_id, "events": event_bus.recent(tenant_id, limit=limit)}


@router.get("/alerts/channels")
async def get_alert_channels(
    tenant_id: str = Query(...),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(
        require_roles("analyst", "sec_approver", "msp_admin", "platform_admin")
    ),
) -> list[dict[str, Any]]:
    await _require_tenant(db, tenant_id, actor)
    return await list_alert_channels(db, tenant_id)


@router.post("/alerts/channels", status_code=201)
async def create_alert_channel(
    req: AlertChannelCreate,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
    actor: ActorContext = Depends(require_roles("sec_approver", "msp_admin", "platform_admin")),
) -> dict[str, Any]:
    await _require_tenant(db, req.tenant_id, actor)
    try:
        return await upsert_alert_channel(
            db,
            settings=settings,
            tenant_id=req.tenant_id,
            name=req.name,
            channel_type=req.channel_type,
            webhook_url=req.webhook_url,
            secret_value=req.secret_value,
            min_severity=req.min_severity,
            actor_id=actor.actor_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/alerts/dispatch")
async def dispatch_alerts(
    req: AlertDispatchRequest,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
    actor: ActorContext = Depends(
        require_roles("analyst", "sec_approver", "msp_admin", "platform_admin")
    ),
) -> dict[str, Any]:
    tenant = await _require_tenant(db, req.tenant_id, actor)
    return await dispatch_outbound_alerts(
        db,
        settings=settings,
        tenant_id=tenant.id,
        tenant_slug=tenant.slug,
        title=req.title,
        severity=req.severity,
        summary=req.summary,
        actor_id=actor.actor_id,
        dry_run=req.dry_run,
    )


@router.post("/webhooks/alertmanager")
async def webhook_alertmanager(
    request: Request,
    tenant_id: str = Query(...),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    raw_body = await request.body()
    sig = request.headers.get("x-webhook-signature-256", "")
    if not verify_hmac_sha256(raw_body, sig, settings.webhook_signing_secret):
        raise HTTPException(status_code=401, detail="Invalid webhook HMAC-SHA256 signature")
    tenant = await _require_tenant(db, tenant_id)
    payload = await request.json()
    res = await ingest_alertmanager_webhook(
        db, tenant_id=tenant.id, tenant_slug=tenant.slug, payload=payload
    )
    event_bus.publish(tenant.id, "webhook.alertmanager", res)
    return res


@router.post("/webhooks/github")
async def webhook_github(
    request: Request,
    tenant_id: str = Query(...),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    raw_body = await request.body()
    sig = request.headers.get("x-hub-signature-256", "")
    if not verify_hmac_sha256(raw_body, sig, settings.webhook_signing_secret):
        raise HTTPException(status_code=401, detail="Invalid GitHub HMAC-SHA256 signature")
    tenant = await _require_tenant(db, tenant_id)
    payload = await request.json()
    res = await ingest_github_security_webhook(
        db, tenant_id=tenant.id, tenant_slug=tenant.slug, payload=payload
    )
    event_bus.publish(tenant.id, "webhook.github", res)
    return res


@router.get("/audit/events")
async def list_audit_events(
    tenant_id: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> list[dict[str, Any]]:
    effective_tid = tenant_id or (
        actor.tenant_id if actor.tenant_id and actor.tenant_id != "*" else None
    )
    stmt = select(AuditEvent).order_by(AuditEvent.seq.desc()).limit(100)
    if effective_tid:
        await _require_tenant(db, effective_tid, actor)
        stmt = stmt.where(AuditEvent.tenant_id == effective_tid)
    rows = (await db.execute(stmt)).scalars().all()
    return [
        {
            "seq": e.seq,
            "tenant_id": e.tenant_id,
            "event_type": e.event_type,
            "actor_id": e.actor_id,
            "payload": e.payload,
            "prev_hash": e.prev_hash,
            "entry_hash": e.entry_hash,
        }
        for e in rows
    ]


@router.get("/audit/verify")
async def audit_verify(
    tenant_id: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    effective_tid = tenant_id or (
        actor.tenant_id if actor.tenant_id and actor.tenant_id != "*" else None
    )
    if effective_tid:
        await _require_tenant(db, effective_tid, actor)
    return await verify_audit_chain(db, tenant_id=effective_tid)


@router.post("/pii/redact")
async def pii_redact(req: PiiRedactRequest) -> dict[str, Any]:
    redacted, count = redact_pii_and_secrets(req.text)
    return {"redacted_text": redacted, "redaction_count": count}


# --- v0.6.0: Kubernetes Admission Webhook (OPA/Kyverno-aligned) ---


class CollectorScheduleCreateRequest(BaseModel):
    tenant_id: str
    provider: str
    interval_seconds: int = Field(default=300, ge=60, le=86400)
    enabled: bool = True
    dry_run: bool = True


@router.get("/admission/policies")
async def get_admission_policies() -> dict[str, Any]:
    return list_admission_policies()


@router.post("/admission/validate")
async def validate_k8s_admission(
    request: Request,
    mode: str = Query("enforce"),
    tenant_id: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    review = await request.json()
    result, violations = evaluate_admission_review(review, mode=mode)
    if tenant_id:
        await _require_tenant(db, tenant_id, actor)
        await append_audit_event(
            db,
            tenant_id=tenant_id,
            event_type="admission.evaluated",
            actor_id=actor.actor_id,
            payload={
                "mode": mode,
                "allowed": result["response"]["allowed"],
                "violation_count": len(violations),
            },
        )
        await db.commit()
    return result


# --- v0.6.0: Scheduled Pull-Collector Daemon ---


@router.get("/collectors/daemon/status")
async def get_collector_daemon_status() -> dict[str, Any]:
    return collector_scheduler.status()


@router.get("/collectors/schedules")
async def list_collector_schedules(
    tenant_id: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    if tenant_id:
        await _require_tenant(db, tenant_id, actor)
    rows = collector_scheduler.list_schedules(tenant_id=tenant_id)
    return {"count": len(rows), "schedules": rows}


@router.post("/collectors/schedules", status_code=201)
async def create_collector_schedule(
    req: CollectorScheduleCreateRequest,
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(
        require_roles("analyst", "sec_approver", "msp_admin", "platform_admin")
    ),
) -> dict[str, Any]:
    await _require_tenant(db, req.tenant_id, actor)
    try:
        provider = normalize_pull_provider(req.provider)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    sched = collector_scheduler.create_schedule(
        tenant_id=req.tenant_id,
        provider=provider,
        interval_seconds=req.interval_seconds,
        enabled=req.enabled,
        dry_run=req.dry_run,
    )
    await append_audit_event(
        db,
        tenant_id=req.tenant_id,
        event_type="collector.schedule_created",
        actor_id=actor.actor_id,
        payload={"schedule_id": sched.id, "provider": provider},
    )
    await db.commit()
    return sched.to_dict()


@router.post("/collectors/schedules/{schedule_id}/toggle")
async def toggle_collector_schedule(schedule_id: str) -> dict[str, Any]:
    try:
        sched = collector_scheduler.toggle_schedule(schedule_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return sched.to_dict()


@router.post("/collectors/schedules/{schedule_id}/run-now")
async def run_collector_schedule_now(
    schedule_id: str,
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    sched = collector_scheduler.get_schedule(schedule_id)
    if sched is None:
        raise HTTPException(status_code=404, detail=f"Unknown schedule '{schedule_id}'")
    await _require_tenant(db, sched.tenant_id, actor)
    updated = collector_scheduler.record_run(
        schedule_id,
        status="ok",
        summary={"mode": "manual_run_now", "provider": sched.provider, "dry_run": sched.dry_run},
    )
    await append_audit_event(
        db,
        tenant_id=sched.tenant_id,
        event_type="collector.schedule_ran",
        actor_id=actor.actor_id,
        payload={"schedule_id": sched.id, "provider": sched.provider},
    )
    await db.commit()
    return updated.to_dict()


# --- v0.6.0: MSP Executive Reports (JSON / CSV / PDF 1.4) ---


@router.get("/reports/executive.json")
async def executive_report_json(
    tenant_id: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> dict[str, Any]:
    if tenant_id:
        await _require_tenant(db, tenant_id, actor)
    return await build_executive_summary(db, tenant_id=tenant_id)


@router.get("/reports/executive.csv")
async def executive_report_csv(
    tenant_id: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> Response:
    if tenant_id:
        await _require_tenant(db, tenant_id, actor)
    summary = await build_executive_summary(db, tenant_id=tenant_id)
    csv_text = render_executive_csv(summary)
    return Response(
        content=csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="aegisbrain-executive-report.csv"'},
    )


@router.get("/reports/executive.pdf")
async def executive_report_pdf(
    tenant_id: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
    actor: ActorContext = Depends(get_current_actor),
) -> Response:
    if tenant_id:
        await _require_tenant(db, tenant_id, actor)
    summary = await build_executive_summary(db, tenant_id=tenant_id)
    pdf_bytes = render_executive_pdf(summary)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="aegisbrain-executive-report.pdf"'},
    )

