# Changelog

## v0.3.0 — 2026-12-26

### Added
- **Native SARIF 2.1.0 & Cloud IAM Ingestion (`backend/app/ingestion/parsers.py`):** New `POST /api/v1/ingest/sarif` (Trivy, Semgrep, CodeQL, Gitleaks, `vibe-audit`) and `POST /api/v1/ingest/cloud-iam` (AWS/GCP/Cloudflare IAM identities, roles, trust policies, and public resources) endpoints normalizing scanner and cloud snapshots directly into the Security Knowledge Graph with SHA-256 snapshots and audit events.
- **Counterfactual What-If Choke-Point Remediation Simulator (`POST /api/v1/attack-paths/what-if`):** Deterministic before-vs-after Dijkstra simulation quantifying exact eliminated paths, forced higher-cost reroutes, peak score delta, blast-radius reduction %, and full crown-jewel isolation before staging patches.
- **Vaulted Connector Credentials & PostgreSQL RLS Session Scoping (`0003_connector_credentials`):** Persistent `connector_credentials` table protected by PostgreSQL `FORCE ROW LEVEL SECURITY` and pure-stdlib PBKDF2-HMAC-SHA256 + SHA-256 CTR + HMAC-SHA256 Encrypt-then-MAC vault (`GET /api/v1/connectors/credentials`, `POST /api/v1/connectors/{name}/credentials`), wired into authenticated Mode A connector probes plus `set_rls_tenant_context()` on PostgreSQL sessions.
- **8-Tool Stdio MCP Server (`@adamblansett/ai-security-brain-mcp@0.3.0`):** Added `simulate_choke_point_mitigation` and `ingest_sarif_findings` tools and fixed `serverInfo.version` to read dynamically from `package.json` (eliminating `0.1.0` drift).
- **Control Plane UI v0.3.0 (`frontend/`):** Added interactive What-If hardening buttons & before/after blast-radius banner, native SARIF 2.1.0 / Cloud IAM JSON ingestion form, encrypted connector credential vault form, and accessible `role="status"` live announcements.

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
