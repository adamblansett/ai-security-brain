"""Tamper-evident SHA-256 hash-chained audit logger and verifier."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AuditEvent

GENESIS_HASH = "0" * 64


def compute_entry_hash(
    *,
    seq: int,
    tenant_id: str,
    event_type: str,
    actor_id: str,
    payload: dict[str, Any],
    prev_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "seq": seq,
            "tenant_id": tenant_id,
            "event_type": event_type,
            "actor_id": actor_id,
            "payload": payload,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


async def append_audit_event(
    db: AsyncSession,
    *,
    tenant_id: str,
    event_type: str,
    actor_id: str,
    payload: dict[str, Any] | None = None,
) -> AuditEvent:
    """Append an immutable tenant-scoped SHA-256 hash-chained audit event (RLS-safe)."""
    last_res = await db.execute(
        select(AuditEvent)
        .where(AuditEvent.tenant_id == tenant_id)
        .order_by(AuditEvent.seq.desc())
        .limit(1)
    )
    last = last_res.scalar_one_or_none()
    seq = 1 if last is None else last.seq + 1
    prev_hash = GENESIS_HASH if last is None else last.entry_hash
    pl = payload or {}
    entry_hash = compute_entry_hash(
        seq=seq,
        tenant_id=tenant_id,
        event_type=event_type,
        actor_id=actor_id,
        payload=pl,
        prev_hash=prev_hash,
    )
    event = AuditEvent(
        seq=seq,
        tenant_id=tenant_id,
        event_type=event_type,
        actor_id=actor_id,
        payload=pl,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(event)
    await db.flush()
    return event


def _verify_single_chain(events: list[AuditEvent]) -> tuple[bool, int | None, str, str]:
    """Verify sequence continuity and payload hashes for a single tenant's ordered events."""
    expected_prev = GENESIS_HASH
    for idx, ev in enumerate(events, start=1):
        if ev.seq != idx or ev.prev_hash != expected_prev:
            return False, ev.seq, "prev_hash or sequence continuity mismatch", expected_prev
        recomputed = compute_entry_hash(
            seq=ev.seq,
            tenant_id=ev.tenant_id,
            event_type=ev.event_type,
            actor_id=ev.actor_id,
            payload=ev.payload,
            prev_hash=ev.prev_hash,
        )
        if recomputed != ev.entry_hash:
            return False, ev.seq, "entry_hash payload tamper detected", expected_prev
        expected_prev = ev.entry_hash
    return True, None, "ok", expected_prev


async def verify_audit_chain(
    db: AsyncSession,
    *,
    tenant_id: str | None = None,
) -> dict[str, Any]:
    """Verify per-tenant SHA-256 hash-chain continuity (RLS-compatible)."""
    stmt = select(AuditEvent)
    if tenant_id is not None:
        stmt = stmt.where(AuditEvent.tenant_id == tenant_id)
    stmt = stmt.order_by(AuditEvent.tenant_id.asc(), AuditEvent.seq.asc())
    events = list((await db.execute(stmt)).scalars().all())

    if tenant_id is not None:
        valid, broken_seq, reason, head = _verify_single_chain(events)
        return {
            "valid": valid,
            "tenant_id": tenant_id,
            "checked_count": len(events),
            "broken_at_seq": broken_seq,
            "reason": reason,
            "head_hash": head,
        }

    by_tenant: dict[str, list[AuditEvent]] = {}
    for ev in events:
        by_tenant.setdefault(ev.tenant_id, []).append(ev)

    checked_total = 0
    last_head = GENESIS_HASH
    for tid, t_events in by_tenant.items():
        valid, broken_seq, reason, head = _verify_single_chain(t_events)
        checked_total += len(t_events)
        last_head = head
        if not valid:
            return {
                "valid": False,
                "tenant_id": tid,
                "checked_count": checked_total,
                "broken_at_seq": broken_seq,
                "reason": reason,
                "head_hash": head,
            }

    return {
        "valid": True,
        "tenant_id": None,
        "tenants_checked": len(by_tenant),
        "checked_count": checked_total,
        "broken_at_seq": None,
        "reason": "ok",
        "head_hash": last_head,
    }
