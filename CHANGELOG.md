# Changelog

## v0.6.0 — 2026-12-29

### Added
- **Kubernetes Admission Webhook (OPA/Kyverno-aligned):** Added `backend/app/admission/service.py` enforcing 6 guardrails (`K8S-001`–`K8S-006`) in `enforce`/`audit` modes via `POST /api/v1/admission/validate` and `GET /api/v1/admission/policies`, plus `deploy/policies/opa/aegisbrain_admission.rego`, `deploy/policies/kyverno/aegisbrain-guardrails.yaml`, and optional Helm `admission-webhook.yaml` template.
- **Scheduled Pull-Collector Daemon:** Added opt-in `CollectorScheduler` (`backend/app/connectors/scheduler.py`, `COLLECTOR_DAEMON_ENABLED=false` by default) exposing `/api/v1/collectors/daemon/status`, `/api/v1/collectors/schedules`, toggle, and manual `run-now` execution with audit logging.
- **MSP Executive Reports (JSON / CSV / PDF 1.4):** Added `backend/app/reports/executive.py` exposing `/api/v1/reports/executive.{json,csv,pdf}` with spreadsheet formula-injection neutralization and a zero-dependency valid PDF 1.4 generator.
- **15-Tool Stdio MCP Server (`@adamblansett/ai-security-brain-mcp@0.6.0`):** Added `validate_k8s_admission`, `list_collector_schedules`, and `get_executive_report`.

## v0.5.0 — 2026-12-27

### Added
- **GCP & Azure Cloud Posture Pull Collectors (`backend/app/connectors/pull_collectors.py`, `POST /api/v1/collectors/{provider}/pull`):** Extended the SSRF-guarded read-only collector suite beyond GitHub, AWS IAM/S3, and Okta SCIM 2.0 with **GCP** (Cloud Asset / IAM bindings & `allUsers` / `allAuthenticatedUsers` public GCS buckets) and **Azure** (Entra / RBAC privileged role assignments & Storage Account `allowBlobPublicAccess` posture) supporting live vaulted bearer tokens (`gcp-posture-collector`, `azure-posture-collector`) and deterministic offline fixtures.
- **Splunk HEC, Elastic ECS & Microsoft Sentinel SIEM Ingest (`backend/app/ingestion/parsers.py`, `POST /api/v1/ingest/siem`):** Added deterministic tenant-scoped SIEM alert parsers for `splunk_hec`, `elastic_ecs`, and `sentinel` normalizing alerts, hosts, identities, IOCs, and cloud resources into the Security Knowledge Graph with SHA-256 `evidence_hash` digests and automatic PII/secret redaction.
- **Opt-In Enterprise OIDC & SAML 2.0 SSO (`backend/app/core/sso.py`, `GET /api/v1/auth/sso/config`, `POST /api/v1/auth/sso/exchange`):** Disabled by default (`SSO_ENABLED=false`) so existing HS256 JWT auth stays untouched. Supports OIDC `RS256`/`ES256` verification via JWKS/PEM with issuer/audience/expiry checks and IdP group-to-RBAC role mapping, plus XXE-hardened SAML 2.0 XML parsing via `defusedxml` (rejecting DTD/entity expansion, expired `NotOnOrAfter`, and bad `Audience`/`Issuer`).
- **Automated GHCR Container Publishing (`.github/workflows/publish-ghcr.yml`):** Builds and publishes `ghcr.io/adamblansett/ai-security-brain-backend` and `ghcr.io/adamblansett/ai-security-brain-frontend` with OCI labels and `v0.5.0`, `0.5.0`, and `latest` tags on GitHub Releases and `workflow_dispatch`.
- **12-Tool Stdio MCP Server (`@adamblansett/ai-security-brain-mcp@0.5.0`):** Added `ingest_siem_alerts` (Splunk HEC / Elastic ECS / Sentinel) and `check_sso_config` tools, and extended `pull_external_collector` to support `github`, `aws_iam`, `okta_scim`, `gcp`, and `azure`.
- **Control Plane UI v0.5.0 & Helm Chart `0.5.0`:** Added one-click GCP IAM/GCS and Azure Entra/Blob pull triggers and credential vault options in the React Control Plane and refreshed `docs/LAUNCH_KIT.md` for `v0.5.0`.

## v0.4.0 — 2026-12-26

### Added
- **Real PostgreSQL 16 + `pgvector` HNSW & Live CI RLS Verification (`0004_pgvector_policies_alerts`, `tests/test_postgres_rls.py`, `.github/workflows/ci.yml`):** Adds `vector(64)` column + HNSW cosine index on `graph_nodes` for PostgreSQL, native `pgvector` cosine search in `semantic_search_nodes()` (with SQLite hybrid fallback), and a dedicated `postgres-pgvector-rls` GitHub Actions job proving non-superuser `FORCE ROW LEVEL SECURITY` cross-tenant isolation and HNSW queries against live `pgvector/pgvector:pg16`.
- **Live Read-Only External Pull Collectors (`backend/app/connectors/pull_collectors.py`, `POST /api/v1/collectors/{provider}/pull`):** Pulls open secret-scanning & Dependabot alerts from GitHub, IAM/S3 exposure snapshots from AWS IAM endpoints, and RFC 7644 SCIM 2.0 users/roles from Okta/Entra using vaulted `ConnectorCredential` bearer tokens with SSRF validation and deterministic `dry_run` mode.
- **Real-Time SSE Event Stream & Outbound Alerting (`backend/app/realtime/events.py`):** Added `GET /api/v1/events/stream` (Server-Sent Events), `GET /api/v1/events/recent`, and SSRF-guarded outbound alert channels (`GET/POST /api/v1/alerts/channels`, `POST /api/v1/alerts/dispatch`) formatting Slack, Discord, PagerDuty Events v2, and HMAC-SHA256 generic webhooks.
- **Custom Policy-as-Code Drift Rules & SARIF 2.1.0 Export (`backend/app/drift/policies.py`, `backend/app/drift/sarif_export.py`):** Added `GET/POST/DELETE /api/v1/policies` evaluated automatically inside `POST /api/v1/drift/scan`, plus `GET /api/v1/export/sarif` exporting open drift findings and reachable crown-jewel attack paths as SARIF 2.1.0 for GitHub Code Scanning and CI gates.
- **10-Tool Stdio MCP Server (`@adamblansett/ai-security-brain-mcp@0.4.0`):** Added `export_sarif_findings` and `pull_external_collector` tools.
- **Control Plane UI v0.4.0 (`frontend/`):** Live SSE connection badge + event ticker, one-click GitHub/AWS/Okta pull collector triggers, Policy-as-Code custom rule form, SARIF 2.1.0 export preview, and outbound Slack/Discord/PagerDuty alert channel management.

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
