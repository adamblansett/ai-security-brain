# Changelog

## v0.2.0 — 2026-12-20

### Added
- **Interactive Control Plane (`frontend/`):** Clickable SVG attack-path graph with node inspector and live path simulation, 5-agent investigation runner, drift scan & per-finding patch synthesis, dry-run patch dispatch (surfacing HTTP `409` HITL blocks), signed compliance evidence bundle compiler/verifier, live Approve/Reject HITL buttons with Separation of Duties, SHA-256 audit chain verifier, MSP cross-client rollup table, and Mode A connector sync buttons.
- **Mode A Live Connector Sync (`POST /api/v1/connectors/{name}/sync`):** SSRF-guarded health probes + deterministic graph normalization for `ai-soc-analyst`, `ai-it-admin`, `ai-compliance-auditor`, `ai-data-governance`, and `code-audit`.
- **HMAC-SHA256 Inbound Webhooks:** `POST /api/v1/webhooks/alertmanager` and `POST /api/v1/webhooks/github` with constant-time signature validation (`401` on bad signature) and production fail-fast `WEBHOOK_SIGNING_SECRET` validation.
- **PostgreSQL `FORCE ROW LEVEL SECURITY` Migration:** Dialect-aware Alembic revision `0002_postgres_rls`.
- **Kubernetes / Helm Chart:** `deploy/helm/ai-security-brain/` with non-root security contexts, health probes, and optional `zeroEgress` NetworkPolicy.
- **QLoRA Verifier & Offline Benchmark Harness:** Multi-edition/multi-patch `training/generate_synthetic_dataset.py`, `training/qlora_config.yaml` (Qwen2.5-7B/14B 4-bit NF4), and `training/eval_benchmark.py`.
- **MCP Publishing Workflows:** Automated npm (Trusted Publishing), GitHub Packages, and Official MCP Registry release workflows + `mcp/smithery.yaml`.
- **Launch Distribution Kit:** Ready-to-post copy in `docs/LAUNCH_KIT.md`.

## v0.1.0 — 2026-12-20
- Initial open-source release of AegisBrain (dual-mode FastAPI + SQLAlchemy 2.0 + React 18 + 6-tool stdio MCP server).
