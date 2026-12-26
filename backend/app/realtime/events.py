"""Real-time SSE event stream bus and SSRF-guarded outbound alerting dispatcher."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
from collections import defaultdict, deque
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.security import decrypt_secret, encrypt_secret
from app.core.ssrf import validate_outbound_url
from app.db.models import AlertChannel
from app.governance.service import append_audit_event

CHANNEL_TYPES = frozenset({"slack", "discord", "pagerduty", "generic_webhook"})
SEVERITY_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3, "critical": 4}


class SecurityEventBus:
    """In-process pub/sub event bus powering SSE live updates for the Control Plane."""

    def __init__(self, history_size: int = 50) -> None:
        self._subscribers: dict[str, set[asyncio.Queue[dict[str, Any]]]] = defaultdict(set)
        self._history: dict[str, deque[dict[str, Any]]] = defaultdict(
            lambda: deque(maxlen=history_size)
        )

    def publish(self, tenant_id: str, event_type: str, data: dict[str, Any]) -> dict[str, Any]:
        envelope = {
            "event": event_type,
            "tenant_id": tenant_id,
            "timestamp": datetime.now(UTC).isoformat(),
            "data": data,
        }
        self._history[tenant_id].append(envelope)
        for key in (tenant_id, "*"):
            for queue in list(self._subscribers.get(key, ())):
                if queue.full():
                    with contextlib.suppress(asyncio.QueueEmpty):
                        queue.get_nowait()
                queue.put_nowait(envelope)
        return envelope

    def recent(self, tenant_id: str, limit: int = 20) -> list[dict[str, Any]]:
        items = list(self._history.get(tenant_id, ()))
        return items[-limit:]

    async def subscribe(
        self,
        tenant_id: str,
        *,
        replay_recent: bool = True,
        max_events: int | None = None,
        heartbeat_seconds: float = 15.0,
    ) -> AsyncIterator[str]:
        """Yield SSE-formatted frames for a tenant."""
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=100)
        self._subscribers[tenant_id].add(queue)
        emitted = 0
        try:
            ready_evt = {
                "event": "stream.connected",
                "tenant_id": tenant_id,
                "timestamp": datetime.now(UTC).isoformat(),
                "data": {"status": "connected"},
            }
            yield f"event: stream.connected\ndata: {json.dumps(ready_evt)}\n\n"
            emitted += 1
            if max_events is not None and emitted >= max_events:
                return

            if replay_recent:
                for past in self.recent(tenant_id, limit=10):
                    yield f"event: {past['event']}\ndata: {json.dumps(past)}\n\n"
                    emitted += 1
                    if max_events is not None and emitted >= max_events:
                        return

            while True:
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=heartbeat_seconds)
                    yield f"event: {msg['event']}\ndata: {json.dumps(msg)}\n\n"
                    emitted += 1
                    if max_events is not None and emitted >= max_events:
                        return
                except TimeoutError:
                    yield ": heartbeat\n\n"
        finally:
            self._subscribers[tenant_id].discard(queue)


event_bus = SecurityEventBus()


def _format_alert_payload(
    channel_type: str,
    *,
    title: str,
    severity: str,
    summary: str,
    tenant_slug: str,
    routing_key: str | None = None,
) -> dict[str, Any]:
    if channel_type == "slack":
        mrkdwn = f"*[{severity.upper()}] {title}*\nTenant: `{tenant_slug}`\n{summary}"
        return {
            "text": f"[{severity.upper()}] AegisBrain ({tenant_slug}): {title}",
            "blocks": [
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": mrkdwn},
                }
            ],
        }
    if channel_type == "discord":
        color = 15158332 if severity == "critical" else 15105570 if severity == "high" else 3447003
        return {
            "embeds": [
                {
                    "title": f"[{severity.upper()}] {title}",
                    "description": f"Tenant: `{tenant_slug}`\n{summary}",
                    "color": color,
                }
            ]
        }
    if channel_type == "pagerduty":
        pd_sev = severity if severity in {"critical", "error", "warning", "info"} else (
            "error" if severity == "high" else "warning"
        )
        return {
            "routing_key": routing_key or "unconfigured",
            "event_action": "trigger",
            "payload": {
                "summary": f"[{tenant_slug}] {title}: {summary}"[:1024],
                "source": "aegisbrain",
                "severity": pd_sev,
            },
        }
    return {
        "source": "aegisbrain",
        "tenant_slug": tenant_slug,
        "severity": severity,
        "title": title,
        "summary": summary,
        "timestamp": datetime.now(UTC).isoformat(),
    }


async def upsert_alert_channel(
    db: AsyncSession,
    *,
    settings: Settings,
    tenant_id: str,
    name: str,
    channel_type: str,
    webhook_url: str,
    secret_value: str | None,
    min_severity: str,
    actor_id: str,
) -> dict[str, Any]:
    """Create or update an SSRF-validated outbound alert channel."""
    ctype = channel_type.strip().lower()
    if ctype not in CHANNEL_TYPES:
        raise ValueError(f"Unsupported channel_type '{ctype}'. Expected: {sorted(CHANNEL_TYPES)}")
    sev = min_severity.strip().lower()
    if sev not in SEVERITY_RANK:
        raise ValueError(f"Unsupported min_severity '{sev}'. Expected: {sorted(SEVERITY_RANK)}")

    safe_url = validate_outbound_url(
        webhook_url.strip(),
        allow_local_orchestrator=settings.allow_local_orchestrator_urls,
        require_https_for_remote=True,
    )
    encrypted_secret = (
        encrypt_secret(secret_value.strip(), settings.vault_master_key)
        if secret_value and secret_value.strip()
        else None
    )

    existing = (
        await db.execute(
            select(AlertChannel).where(
                AlertChannel.tenant_id == tenant_id,
                AlertChannel.name == name.strip(),
            )
        )
    ).scalar_one_or_none()
    if existing is None:
        ch = AlertChannel(
            tenant_id=tenant_id,
            name=name.strip(),
            channel_type=ctype,
            webhook_url=safe_url,
            encrypted_secret=encrypted_secret,
            min_severity=sev,
            enabled=True,
            created_by=actor_id,
        )
        db.add(ch)
        await db.flush()
    else:
        ch = existing
        ch.channel_type = ctype
        ch.webhook_url = safe_url
        if encrypted_secret is not None:
            ch.encrypted_secret = encrypted_secret
        ch.min_severity = sev
        ch.enabled = True
        await db.flush()

    await append_audit_event(
        db,
        tenant_id=tenant_id,
        event_type="alert_channel.configured",
        actor_id=actor_id,
        payload={"name": ch.name, "channel_type": ch.channel_type, "min_severity": ch.min_severity},
    )
    await db.commit()
    return {
        "id": ch.id,
        "name": ch.name,
        "channel_type": ch.channel_type,
        "webhook_url": ch.webhook_url,
        "min_severity": ch.min_severity,
        "has_secret": bool(ch.encrypted_secret),
        "enabled": ch.enabled,
    }


async def list_alert_channels(db: AsyncSession, tenant_id: str) -> list[dict[str, Any]]:
    rows = (
        (
            await db.execute(
                select(AlertChannel)
                .where(AlertChannel.tenant_id == tenant_id)
                .order_by(AlertChannel.name.asc())
            )
        )
        .scalars()
        .all()
    )
    return [
        {
            "id": ch.id,
            "name": ch.name,
            "channel_type": ch.channel_type,
            "webhook_url": ch.webhook_url,
            "min_severity": ch.min_severity,
            "has_secret": bool(ch.encrypted_secret),
            "enabled": ch.enabled,
        }
        for ch in rows
    ]


async def dispatch_outbound_alerts(
    db: AsyncSession,
    *,
    settings: Settings,
    tenant_id: str,
    tenant_slug: str,
    title: str,
    severity: str,
    summary: str,
    actor_id: str,
    dry_run: bool = False,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Deliver a security alert to all matching enabled tenant alert channels."""
    sev = severity.strip().lower()
    sev_rank = SEVERITY_RANK.get(sev, 2)
    channels = (
        (
            await db.execute(
                select(AlertChannel).where(
                    AlertChannel.tenant_id == tenant_id, AlertChannel.enabled.is_(True)
                )
            )
        )
        .scalars()
        .all()
    )

    deliveries: list[dict[str, Any]] = []
    for ch in channels:
        if sev_rank < SEVERITY_RANK.get(ch.min_severity, 3):
            continue
        secret_plain = (
            decrypt_secret(ch.encrypted_secret, settings.vault_master_key)
            if ch.encrypted_secret
            else None
        )
        payload = _format_alert_payload(
            ch.channel_type,
            title=title,
            severity=sev,
            summary=summary,
            tenant_slug=tenant_slug,
            routing_key=secret_plain if ch.channel_type == "pagerduty" else None,
        )
        body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        status_str = "dry_run_formatted"

        if not dry_run:
            safe_url = validate_outbound_url(
                ch.webhook_url,
                allow_local_orchestrator=settings.allow_local_orchestrator_urls,
                require_https_for_remote=True,
            )
            headers = {"content-type": "application/json"}
            if secret_plain and ch.channel_type == "generic_webhook":
                sig = hmac.new(
                    secret_plain.encode("utf-8"), body_bytes, hashlib.sha256
                ).hexdigest()
                headers["x-aegisbrain-signature-256"] = f"sha256={sig}"
            try:
                async with httpx.AsyncClient(timeout=6.0, transport=transport) as client:
                    resp = await client.post(safe_url, content=body_bytes, headers=headers)
                    status_str = f"http_{resp.status_code}"
            except Exception:
                status_str = "delivery_failed"

        deliveries.append(
            {
                "channel": ch.name,
                "channel_type": ch.channel_type,
                "status": status_str,
                "payload_preview": payload if dry_run else None,
            }
        )

    event_bus.publish(
        tenant_id,
        "alert.dispatched",
        {"title": title, "severity": sev, "delivered_count": len(deliveries)},
    )
    await append_audit_event(
        db,
        tenant_id=tenant_id,
        event_type="alert.dispatched",
        actor_id=actor_id,
        payload={"title": title, "severity": sev, "channels": [d["channel"] for d in deliveries]},
    )
    await db.commit()
    return {"severity": sev, "delivered_count": len(deliveries), "deliveries": deliveries}
