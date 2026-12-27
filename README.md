# AegisBrain — AI IT Security Brain

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![MCP](https://img.shields.io/badge/MCP-12%20Tools-6366F1.svg)](mcp/)
[![npm](https://img.shields.io/npm/v/%40adamblansett%2Fai-security-brain-mcp.svg)](https://www.npmjs.com/package/@adamblansett/ai-security-brain-mcp)

> Open-source, self-hosted **AI IT Security Brain** uniting **Splunk HEC / Elastic ECS / Microsoft Sentinel** SIEM alerts, live **GitHub / AWS / Okta / GCP / Azure** pull collectors, SARIF 2.1.0 ingest & export, opt-in **OIDC (RS256/ES256) & SAML 2.0** Enterprise SSO, Policy-as-Code drift rules, and compliance controls into a single **PostgreSQL 16 + `pgvector` HNSW Security Knowledge Graph** with deterministic attack-path & What-If simulation, a 5-agent grounded investigation loop, dry-run auto-patching, live SSE + Slack/Discord/PagerDuty alerting, tiered local-first LLMs, GHCR container images, and a **12-tool stdio MCP sensor mesh**.

**Live Interactive Simulator:** [adamblansett.com/tools/security-brain-simulator](https://adamblansett.com/tools/security-brain-simulator/) · **Case Study:** [adamblansett.com/portfolio/ai-security-brain](https://adamblansett.com/portfolio/ai-security-brain/) · **MCP npm Package:** `npx -y @adamblansett/ai-security-brain-mcp`

---

## Dual-Mode Ecosystem Architecture

Set `BRAIN_MODE` to run AegisBrain either way—or both together:

- **Mode A (`orchestrator`) — Unified Control-Plane Orchestrator:** Connects over SSRF-guarded HTTP/MCP adapters with PBKDF2 + HMAC-vaulted bearer tokens to specialist open-source platforms (`ai-soc-analyst`, `ai-it-admin`, `ai-compliance-auditor`, `ai-data-governance`, `code-audit`) to correlate cross-domain signals and dispatch `409`-gated actions back to each service.
- **Mode B (`standalone`) — Standalone All-in-One Platform:** Self-contained graph engine, native SARIF 2.1.0, Cloud IAM, and Splunk/Elastic/Sentinel SIEM ingestion, GCP/Azure/AWS/Okta/GitHub pull collectors, attack-path & What-If solver, drift scanner, patch synthesizer, compliance bundle exporter, multi-tenant RLS workspace, and UI with zero external repo dependencies.
- **Hybrid (`hybrid`, default):** Runs native collectors alongside any configured Mode A adapter URLs.

## Three Edition Profiles

One codebase adapts cleanly across three audience editions via `tenant.edition`:

| Edition | Profile | Security & Governance Posture |
| :--- | :--- | :--- |
| **Enterprise VPC / Air-Gapped** | `enterprise_vpc` | Single-tenant Docker/K8s, hard `zero_egress` Ollama/vLLM lock, opt-in OIDC/SAML 2.0 SSO, HIPAA / SOC 2 / NIST CSF 2.0 / ISO 27001 signed evidence bundles |
| **MSP & vCISO Command Center** | `msp_vciso` | Hierarchical multi-tenant workspaces, cross-client risk & SLA rollups (`/api/v1/tenants/msp-rollup`), delegated RBAC & CI-proven PostgreSQL `FORCE RLS` |
| **Startup "AI CISO" SaaS** | `startup_saas` | Fast onboarding, instant blast-radius score, SOC 2 fast-track, dry-run Terraform / SCIM 2.0 / GitHub PR diffs |

## Four Core Intelligence Pillars

1. **Unified Asset–Identity–Threat–Compliance Knowledge Graph (`app/graph/`, `app/ingestion/`, `app/connectors/`):** 11 node kinds (`identity`, `role`, `asset`, `cloud_resource`, `repo`, `secret`, `alert`, `ioc`, `vulnerability`, `control`, `data_store`) and 8 edge kinds (`HAS_ACCESS`, `CAN_ASSUME`, `HOSTS`, `EXPOSES`, `VIOLATES_CONTROL`, `TRIGGERED_BY`, `CONTAINS_PII`, `DEPENDS_ON`) fed by native **SARIF 2.1.0**, **Splunk HEC / Elastic ECS / Microsoft Sentinel** SIEM alerts (PII-redacted with SHA-256 evidence hashes), **GCP / Azure / AWS / Okta / GitHub** pull collectors, and HMAC webhooks, with deterministic SHA-256 snapshot digests and `pgvector` HNSW semantic search.
2. **Deterministic Attack-Path & What-If Simulation + 5-Agent Investigation (`app/simulation/`, `app/agents/`):** Weighted Dijkstra/BFS traversal computes ranked paths to crown-jewel assets, high-centrality **choke points**, and counterfactual **What-If blast-radius drops** before invoking the 5-agent grounded pipeline (`TriageAgent`, `IdentityBlastRadiusAgent`, `ThreatIntelAgent`, `ComplianceImpactAgent`, `RemediationPlannerAgent`). Every claim cites exact graph node/edge IDs and evidence hashes.
3. **Continuous Posture/Drift Brain & Auto-Patch Synthesizer (`app/drift/`, `app/patches/`):** Evaluates built-in + custom Policy-as-Code Cloud/IAM, SaaS/SCIM, GitHub/CI, TLS, and Compliance drift, exports SARIF 2.1.0, and synthesizes dry-run **Terraform HCL**, **RFC 7644 SCIM 2.0 `BulkRequest`**, **GitHub PR**, and **WAF rule** diffs with rollback plans and static safety checks (**Zero Blind Shell Execution**).
4. **Tiered Security LLM Router, QLoRA Scaffold & 12-Tool MCP Sensor Mesh (`app/llm/`, `training/`, `mcp/`):** Offline deterministic `mock` mode, local-first Ollama/vLLM (`zero_egress`), and PII/secret-redacted cloud fallback (`LLM_REDACT_PII_FOR_CLOUD=true`). Includes a synthetic-data QLoRA generator (`training/`) and zero-dependency stdio MCP server (`@adamblansett/ai-security-brain-mcp`) published to npm & the Official MCP Registry exposing **12 tools**.

## Security & Operational Invariants

- **Fail-Fast Production Validation:** `validate_production_security()` refuses startup in `APP_ENV=production` if default secrets or wildcard `*` CORS remain active.
- **RBAC + Opt-In Enterprise SSO + HTTP `409` HITL Gate + Separation of Duties:** Five roles (`viewer`, `analyst`, `sec_approver`, `msp_admin`, `platform_admin`), opt-in OIDC (`RS256`/`ES256`) and XXE-hardened SAML 2.0 SSO (`SSO_ENABLED=false` default) with IdP group-to-RBAC mapping. Unapproved patch dispatch returns `HTTP 409 Conflict`, and requesters cannot self-approve when `ENFORCE_SEPARATION_OF_DUTIES=true`.
- **Authenticated Secret Vault:** Pure-stdlib PBKDF2-HMAC-SHA256 + SHA-256 CTR + HMAC-SHA256 Encrypt-then-MAC vault backing per-tenant `connector_credentials` (protected by CI-verified PostgreSQL 16 `FORCE ROW LEVEL SECURITY`).
- **SSRF Protection:** Blocks RFC 1918, loopback, link-local, and cloud metadata (`169.254.169.254`) targets unless explicitly allowlisted for local orchestrator adapters.
- **Tamper-Evident Audit Chain:** Append-only SHA-256 hash-chained `audit_events` verifiable via `GET /api/v1/audit/verify`.
- **Zero Blind Shell Execution:** No arbitrary subprocess execution anywhere in `backend/app/`; hazardous shell patterns are blocked inside the patch safety verifier.

## Quickstart

### Backend (FastAPI + SQLite Dev / PostgreSQL Prod)

```bash
cd backend
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
alembic upgrade head
uvicorn app.main:app --reload --port 8000
```

Load the 3-edition demo dataset (`acme-health-vpc`, `vanguard-msp-hub` + `northstar-fintech`, `launchfast-ai`):

```bash
curl -X POST http://127.0.0.1:8000/api/v1/seed/demo
```

Verify backend lint, strict types, and tests:

```bash
ruff check app tests
mypy app
pytest -v
```

### Frontend Control Plane (React 18 + Vite + Tailwind)

```bash
cd frontend
npm ci
npm run dev
```

Verify typecheck, unit tests, production bundle, and dependency audit:

```bash
npx tsc --noEmit
npm run test
npm run build
npm audit --omit=dev --audit-level=high
```

### MCP Server (`@adamblansett/ai-security-brain-mcp` — 12 Tools)

```bash
npx -y @adamblansett/ai-security-brain-mcp
# or from a local checkout:
cd mcp && node --test test/mcp.test.mjs && node bin/mcp.mjs
```

### Docker Compose & Prebuilt GHCR Images

```bash
docker compose up --build
# Or pull prebuilt release images from GHCR:
docker pull ghcr.io/adamblansett/ai-security-brain-backend:v0.5.0
docker pull ghcr.io/adamblansett/ai-security-brain-frontend:v0.5.0
```

- Frontend Control Plane: `http://localhost:3000`
- Backend API & OpenAPI Docs: `http://localhost:8000/docs`
- Optional local Ollama profile: `docker compose --profile ollama up --build`

## Key API Endpoints (`/api/v1`)

| Domain | Endpoints |
| :--- | :--- |
| Health & Metrics | `GET /health`, `/health/live`, `/health/ready`, `/metrics` |
| Auth, SSO & Tenants | `GET /auth/me`, `POST /auth/token`, `GET /auth/sso/config`, `POST /auth/sso/exchange`, `GET/POST /tenants`, `GET /tenants/msp-rollup` |
| Knowledge Graph | `GET /graph`, `POST /graph/nodes`, `POST /graph/edges`, `GET /graph/search` |
| Ingestion & Pull Collectors | `POST /ingest/sarif`, `POST /ingest/cloud-iam`, `POST /ingest/siem`, `POST /collectors/{provider}/pull` (`github`, `aws_iam`, `okta_scim`, `gcp`, `azure`), `POST /webhooks/alertmanager`, `POST /webhooks/github` |
| Attack Paths & What-If | `POST /attack-paths/simulate`, `POST /attack-paths/what-if`, `GET /attack-paths` |
| Investigations | `GET /investigations`, `POST /investigations/run` |
| Drift, Policies & SARIF | `POST /drift/scan`, `GET /drift/findings`, `GET/POST/DELETE /policies`, `GET /export/sarif`, `GET /patches`, `POST /patches/synthesize`, `POST /patches/{id}/dispatch` |
| Real-Time SSE & Alerts | `GET /events/stream`, `GET /events/recent`, `GET/POST /alerts/channels`, `POST /alerts/dispatch` |
| Compliance & Connectors | `GET /compliance/posture`, `POST /compliance/evidence-bundle`, `GET /connectors`, `POST /connectors/{name}/sync`, `GET /connectors/credentials`, `POST /connectors/{name}/credentials` |
| Governance & Seed | `GET /approvals`, `POST /approvals/{id}/decide`, `GET /audit/events`, `GET /audit/verify`, `POST /pii/redact`, `POST /seed/demo` |

## License

Licensed under the [MIT License](LICENSE).

---

## Production Deployment & Custom Engineering

Need AegisBrain deployed air-gapped inside your VPC, wired into your cloud/IdP/SIEM, or fine-tuned with custom security LoRA adapters?

- **Interactive Attack-Path Simulator:** [adamblansett.com/tools/security-brain-simulator](https://adamblansett.com/tools/security-brain-simulator/)
- **Architecture Case Study:** [adamblansett.com/portfolio/ai-security-brain](https://adamblansett.com/portfolio/ai-security-brain/)
- **Next Steps:** [Book a free 30-minute call](https://adamblansett.com/book/) or start with a fixed-scope [48-Hour Codebase Audit ($2,500)](https://adamblansett.com/services/#codebase-audit).
