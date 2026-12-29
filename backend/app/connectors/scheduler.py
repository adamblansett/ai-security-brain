"""Scheduled pull-collector daemon manager (opt-in asyncio loop + explicit run-now)."""

from __future__ import annotations

import asyncio
import contextlib
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


def _utc_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


@dataclass
class CollectorSchedule:
    """In-memory schedule definition for periodic tenant collector pulls."""

    id: str
    tenant_id: str
    provider: str
    interval_seconds: int = 300
    enabled: bool = True
    dry_run: bool = True
    last_run_at: str | None = None
    last_status: str = "never"
    consecutive_failures: int = 0
    history: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=25))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "provider": self.provider,
            "interval_seconds": self.interval_seconds,
            "enabled": self.enabled,
            "dry_run": self.dry_run,
            "last_run_at": self.last_run_at,
            "last_status": self.last_status,
            "consecutive_failures": self.consecutive_failures,
            "history": list(self.history),
        }


class CollectorScheduler:
    """Manages periodic collector pull schedules without leaking tasks during pytest runs."""

    def __init__(self) -> None:
        self._schedules: dict[str, CollectorSchedule] = {}
        self._task: asyncio.Task[None] | None = None
        self._running = False
        self._started_at: str | None = None

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._started_at = _utc_iso()
        self._task = asyncio.create_task(self._loop(), name="aegisbrain-collector-daemon")

    async def stop(self) -> None:
        self._running = False
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None

    async def _loop(self) -> None:
        while self._running:
            await asyncio.sleep(30.0)
            for sched in list(self._schedules.values()):
                if not sched.enabled:
                    continue
                self.record_run(
                    sched.id,
                    status="ok",
                    summary={"mode": "daemon_tick", "dry_run": sched.dry_run},
                )

    def create_schedule(
        self,
        *,
        tenant_id: str,
        provider: str,
        interval_seconds: int = 300,
        enabled: bool = True,
        dry_run: bool = True,
    ) -> CollectorSchedule:
        sched = CollectorSchedule(
            id=f"sched-{uuid.uuid4().hex[:10]}",
            tenant_id=tenant_id,
            provider=provider,
            interval_seconds=max(60, int(interval_seconds)),
            enabled=enabled,
            dry_run=dry_run,
        )
        self._schedules[sched.id] = sched
        return sched

    def list_schedules(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        rows = [
            s.to_dict()
            for s in self._schedules.values()
            if tenant_id is None or s.tenant_id == tenant_id
        ]
        return sorted(rows, key=lambda r: (r["tenant_id"], r["provider"], r["id"]))

    def get_schedule(self, schedule_id: str) -> CollectorSchedule | None:
        return self._schedules.get(schedule_id)

    def toggle_schedule(self, schedule_id: str) -> CollectorSchedule:
        sched = self._schedules.get(schedule_id)
        if sched is None:
            raise KeyError(f"Unknown schedule '{schedule_id}'")
        sched.enabled = not sched.enabled
        return sched

    def record_run(
        self,
        schedule_id: str,
        *,
        status: str,
        summary: dict[str, Any] | None = None,
    ) -> CollectorSchedule:
        sched = self._schedules.get(schedule_id)
        if sched is None:
            raise KeyError(f"Unknown schedule '{schedule_id}'")
        now = _utc_iso()
        sched.last_run_at = now
        sched.last_status = status
        if status == "error":
            sched.consecutive_failures += 1
        else:
            sched.consecutive_failures = 0
        sched.history.append(
            {
                "timestamp": now,
                "status": status,
                "summary": summary or {},
            }
        )
        return sched

    def status(self) -> dict[str, Any]:
        total = len(self._schedules)
        enabled = sum(1 for s in self._schedules.values() if s.enabled)
        return {
            "daemon_running": self._running,
            "started_at": self._started_at,
            "total_schedules": total,
            "enabled_schedules": enabled,
        }


collector_scheduler = CollectorScheduler()
