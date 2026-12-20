"""HMAC-SHA256 verification and graph ingestion for inbound security webhooks."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.governance.service import append_audit_event
from app.graph.service import capture_snapshot, upsert_edge, upsert_node


def verify_hmac_sha256(body_bytes: bytes, signature_header: str, secret: str) -> bool:
    """Verify HMAC-SHA256 webhook signature accepting `sha256=<hex>` or raw `<hex>`."""
    if not signature_header or not secret:
        return False
    provided = signature_header.strip()
    if provided.lower().startswith("sha256="):
        provided = provided[7:].strip()
    expected = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return hmac.compare_digest(provided.lower(), expected.lower())


async def ingest_alertmanager_webhook(
    db: AsyncSession,
    *,
    tenant_id: str,
    tenant_slug: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Normalize Alertmanager alerts into Knowledge Graph alert nodes."""
    alerts = payload.get("alerts")
    if not isinstance(alerts, list):
        alerts = []

    ingested = 0
    for idx, raw in enumerate(alerts):
        if not isinstance(raw, dict):
            continue
        raw_labels = raw.get("labels")
        labels: dict[str, Any] = raw_labels if isinstance(raw_labels, dict) else {}
        raw_ann = raw.get("annotations")
        annotations: dict[str, Any] = raw_ann if isinstance(raw_ann, dict) else {}
        alert_name = str(labels.get("alertname", f"alert-{idx}"))
        severity = str(labels.get("severity", "high")).lower()
        risk = 92.0 if severity == "critical" else 76.0 if severity == "high" else 52.0
        ext_key = f"{tenant_slug}:webhook:am:{alert_name}:{labels.get('instance', idx)}"
        node = await upsert_node(
            db,
            tenant_id=tenant_id,
            external_key=ext_key,
            node_kind="alert",
            label=f"Alertmanager: {alert_name}",
            risk_score=risk,
            internet_exposed=severity in {"critical", "high"},
            attributes={
                "source": "alertmanager_webhook",
                "severity": severity,
                "summary": str(annotations.get("summary", alert_name)),
                "status": str(raw.get("status", "firing")),
            },
        )
        ingested += 1
        if labels.get("target_key"):
            tgt = await upsert_node(
                db,
                tenant_id=tenant_id,
                external_key=f"{tenant_slug}:{labels['target_key']}",
                node_kind="asset",
                label=str(labels["target_key"]),
                risk_score=65.0,
            )
            await upsert_edge(
                db,
                tenant_id=tenant_id,
                source_id=node.id,
                target_id=tgt.id,
                edge_kind="TRIGGERED_BY",
                weight=0.8,
                exploitability=0.85,
                evidence={"webhook": "alertmanager"},
            )

    snap = await capture_snapshot(db, tenant_id)
    await append_audit_event(
        db,
        tenant_id=tenant_id,
        event_type="webhook.ingested",
        actor_id="alertmanager-webhook",
        payload={"source": "alertmanager", "ingested_count": ingested},
    )
    await db.commit()
    return {
        "source": "alertmanager",
        "ingested_count": ingested,
        "snapshot_sha256": snap.sha256_digest,
    }


async def ingest_github_security_webhook(
    db: AsyncSession,
    *,
    tenant_id: str,
    tenant_slug: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Normalize GitHub Dependabot / secret-scanning / code-scanning webhook payloads."""
    raw_repo = payload.get("repository")
    repo: dict[str, Any] = raw_repo if isinstance(raw_repo, dict) else {}
    repo_name = str(repo.get("full_name", repo.get("name", "unknown-repo")))
    raw_alert = payload.get("alert")
    alert: dict[str, Any] = raw_alert if isinstance(raw_alert, dict) else payload
    alert_num = alert.get("number", "0")

    is_secret = "secret_type" in alert
    node_kind = "secret" if is_secret else "vulnerability"
    summary = str(
        alert.get("secret_type_display_name")
        or alert.get("rule", {}).get("description")
        or alert.get("security_advisory", {}).get("summary")
        or f"GitHub security alert #{alert_num}"
    )

    repo_node = await upsert_node(
        db,
        tenant_id=tenant_id,
        external_key=f"{tenant_slug}:repo:{repo_name}",
        node_kind="repo",
        label=repo_name,
        risk_score=60.0,
    )
    finding_node = await upsert_node(
        db,
        tenant_id=tenant_id,
        external_key=f"{tenant_slug}:gh:{node_kind}:{repo_name}:{alert_num}",
        node_kind=node_kind,
        label=summary[:180],
        risk_score=90.0 if is_secret else 78.0,
        attributes={
            "source": "github_webhook",
            "action": str(payload.get("action", "created")),
            "in_repo": is_secret,
        },
    )
    await upsert_edge(
        db,
        tenant_id=tenant_id,
        source_id=repo_node.id,
        target_id=finding_node.id,
        edge_kind="EXPOSES",
        weight=0.8,
        exploitability=0.85 if is_secret else 0.72,
        evidence={"webhook": "github", "alert_number": alert_num},
    )
    snap = await capture_snapshot(db, tenant_id)
    await append_audit_event(
        db,
        tenant_id=tenant_id,
        event_type="webhook.ingested",
        actor_id="github-webhook",
        payload={"source": "github", "repo": repo_name, "node_id": finding_node.id},
    )
    await db.commit()
    return {
        "source": "github",
        "repo": repo_name,
        "node_kind": node_kind,
        "node_id": finding_node.id,
        "snapshot_sha256": snap.sha256_digest,
    }
