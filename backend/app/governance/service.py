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
    """Append an immutable SHA-256 hash-chained audit event."""
    last_res = await db.execute(select(AuditEvent).order_by(AuditEvent.seq.desc()).limit(1))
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


async def verify_audit_chain(db: AsyncSession) -> dict[str, Any]:
    """Verify full SHA-256 hash-chain continuity across all audit events."""
    res = await db.execute(select(AuditEvent).order_by(AuditEvent.seq.asc()))
    events = list(res.scalars().all())
    expected_prev = GENESIS_HASH
    for idx, ev in enumerate(events, start=1):
        if ev.seq != idx or ev.prev_hash != expected_prev:
            return {
                "valid": False,
                "checked_count": idx,
                "broken_at_seq": ev.seq,
                "reason": "prev_hash or sequence continuity mismatch",
                "head_hash": expected_prev,
            }
        recomputed = compute_entry_hash(
            seq=ev.seq,
            tenant_id=ev.tenant_id,
            event_type=ev.event_type,
            actor_id=ev.actor_id,
            payload=ev.payload,
            prev_hash=ev.prev_hash,
        )
        if recomputed != ev.entry_hash:
            return {
                "valid": False,
                "checked_count": idx,
                "broken_at_seq": ev.seq,
                "reason": "entry_hash payload tamper detected",
                "head_hash": expected_prev,
            }
        expected_prev = ev.entry_hash
    return {
        "valid": True,
        "checked_count": len(events),
        "broken_at_seq": None,
        "reason": "ok",
        "head_hash": expected_prev,
    }
