# AegisBrain `v0.5.0` Launch Distribution Kit

Ready-to-paste launch copy for **AegisBrain (`adamblansett/ai-security-brain`) `v0.5.0`** across Hacker News, `r/netsec`, LinkedIn, and X/Twitter.

---

## 1. Show HN (Hacker News)

**Title:**
`Show HN: AegisBrain v0.5 – Open-source AI IT Security Brain on Postgres 16 + pgvector + MCP`

**Text:**
I built AegisBrain (MIT) to solve a correlation gap I kept running into on security audits: Splunk/Elastic/Sentinel SIEM alerts, AWS/GCP/Azure IAM & public storage posture, Okta SCIM access, leaked repo secrets, and SOC 2/HIPAA controls all sit in siloed dashboards. None of them tell you the single choke point that collapses 4 attack paths into your PII database.

Two core architectural choices:
1. **PostgreSQL 16 + `pgvector` HNSW instead of Neo4j:** Keeps self-hosted and air-gapped VPC deployments to one database, proves non-superuser `FORCE ROW LEVEL SECURITY` cross-tenant isolation in GitHub Actions CI, and keeps graph snapshots, HITL approvals, and SHA-256 hash-chained `audit_events` inside the same ACID transaction.
2. **Deterministic Dijkstra math before any LLM runs:** LLMs never guess blast radius or invent hops. A weighted Dijkstra solver computes exact attack paths, choke points, and counterfactual What-If blast-radius drops first; a 5-agent loop cites real node/edge IDs and SHA-256 evidence hashes, and dry-run Terraform/SCIM 2.0/GitHub PR/WAF patches stay gated behind HTTP `409` HITL approvals + Separation of Duties.

What's new in `v0.5.0`:
- **Multi-cloud read-only pull collectors:** GitHub, AWS IAM/S3, Okta SCIM 2.0, **GCP** (Cloud Asset/IAM & public GCS buckets), and **Azure** (Entra/RBAC & public Blob Storage) with SSRF guards and PBKDF2/HMAC vaulted credentials
- **PII-safe SIEM ingest (`POST /api/v1/ingest/siem`):** Deterministic parsers for **Splunk HEC**, **Elastic ECS**, and **Microsoft Sentinel** with SHA-256 evidence hashes
- **Opt-in Enterprise SSO:** OIDC (`RS256`/`ES256` JWKS/PEM) + XXE-hardened SAML 2.0 (`defusedxml`) with IdP group-to-RBAC mapping
- **12-tool zero-dep stdio MCP server:** Live on npm (`npx -y @adamblansett/ai-security-brain-mcp`) and the **Official MCP Registry** (`io.github.adamblansett/ai-security-brain-mcp`)
- **Prebuilt GHCR images:** `ghcr.io/adamblansett/ai-security-brain-backend:v0.5.0` & `ghcr.io/adamblansett/ai-security-brain-frontend:v0.5.0`

Links:
- GitHub (MIT): https://github.com/adamblansett/ai-security-brain
- npm MCP Server: https://www.npmjs.com/package/@adamblansett/ai-security-brain-mcp
- Zero-signup browser simulator: https://adamblansett.com/tools/security-brain-simulator/
- Architecture write-up: https://adamblansett.com/blog/building-open-source-ai-it-security-brain-knowledge-graph-pgvector-mcp/

Would love technical feedback on the graph ontology, SIEM entity normalization, or choke-point weighting.

---

## 2. `r/netsec`

**Title:**
`AegisBrain v0.5.0 (MIT): Self-hosted security knowledge graph on Postgres 16 FORCE RLS + pgvector, Splunk/Elastic/Sentinel SIEM ingest, AWS/GCP/Azure/Okta/GitHub collectors, OIDC/SAML SSO, and 12-tool MCP`

**Body:**
Sharing **AegisBrain `v0.5.0`** (MIT), an open-source, air-gap-ready security graph and deterministic attack-path engine designed so teams don't need Neo4j or cloud LLM egress to correlate SIEM alerts, IAM drift, and cloud exposure.

**Key technical details:**
- **CI-proven PostgreSQL 16 `FORCE ROW LEVEL SECURITY` + `pgvector` HNSW:** Non-superuser (`NOSUPERUSER NOBYPASSRLS`) integration tests run on every PR against live `pgvector/pgvector:pg16` proving cross-tenant isolation across all 13 tables and HNSW cosine queries.
- **Deterministic attack-path & counterfactual What-If solver:** Computes exact shortest attack paths to crown jewels, choke-point centrality, and before/after blast-radius drop before invoking the 5-agent grounded investigation pipeline.
- **Multi-cloud & SIEM normalization:**
  - Read-only SSRF-guarded pull collectors for **GitHub, AWS IAM/S3, Okta SCIM 2.0, GCP IAM/GCS, and Azure Entra/Blob** (vaulted via pure-stdlib PBKDF2-HMAC-SHA256 + SHA-256 CTR + HMAC-SHA256).
  - Deterministic `POST /api/v1/ingest/siem` parsers for **Splunk HEC**, **Elastic ECS**, and **Microsoft Sentinel** with SHA-256 evidence hashes and PII/secret redaction before persistence.
  - Native **SARIF 2.1.0** ingest (Trivy, Semgrep, CodeQL, Gitleaks) and SARIF 2.1.0 export for GitHub Code Scanning.
- **Hardened Governance & Enterprise Auth:**
  - Opt-in **OIDC (`RS256`/`ES256`, rejects `alg=none`/HS256 confusion)** and **SAML 2.0 (`defusedxml`, rejects DTD/XXE/Billion Laughs)** with IdP group-to-RBAC role mapping.
  - Zero blind shell execution: synthesized Terraform HCL, SCIM 2.0 `BulkRequest`, GitHub PR, and WAF patches are dry-run gated behind HTTP `409` HITL approvals, Separation of Duties, static unsafe-pattern checks, and a SHA-256 hash-chained audit ledger.
- **Distribution:**
  - 12-tool stdio MCP server on npm (`npx -y @adamblansett/ai-security-brain-mcp`) and Official MCP Registry (`io.github.adamblansett/ai-security-brain-mcp`).
  - Non-root GHCR images (`ghcr.io/adamblansett/ai-security-brain-backend:v0.5.0`, `ghcr.io/adamblansett/ai-security-brain-frontend:v0.5.0`) + Helm chart with zero-egress NetworkPolicy.

Repo: https://github.com/adamblansett/ai-security-brain
Browser simulator (no signup): https://adamblansett.com/tools/security-brain-simulator/

---

## 3. LinkedIn Post

Most security teams don't have a *detection* problem—they have a *correlation* problem.

Splunk/Elastic/Sentinel alerts, AWS/GCP/Azure IAM permissions, Okta SCIM accounts, leaked GitHub secrets, and SOC 2/HIPAA controls all live in disconnected consoles.

Today I released **AegisBrain v0.5.0** (MIT open-source): a self-hosted AI IT Security Brain built on **PostgreSQL 16 + pgvector HNSW** instead of a separate graph database.

What ships in `v0.5.0`:
- **Multi-Cloud Pull Collectors:** GitHub, AWS IAM/S3, Okta SCIM 2.0, **GCP** (Cloud Asset/IAM & public GCS), and **Azure** (Entra/RBAC & public Blob Storage) with SSRF guards and encrypted credential vaulting
- **SIEM Alert Ingest:** Deterministic **Splunk HEC**, **Elastic ECS**, and **Microsoft Sentinel** parsers with SHA-256 evidence hashes and automatic PII redaction
- **Enterprise SSO (Opt-In):** OIDC (`RS256`/`ES256`) + XXE-hardened SAML 2.0 with IdP group-to-RBAC role mapping
- **Deterministic Blast Radius First:** Dijkstra attack-path, choke-point & counterfactual **What-If** simulation runs *before* any LLM touches an incident—then 5 specialist agents cite real node/edge IDs & SHA-256 hashes
- **CI-Proven Multi-Tenant Isolation:** PostgreSQL 16 `FORCE ROW LEVEL SECURITY` verified against a non-superuser role on every PR
- **Dry-Run Auto-Patching:** Terraform HCL, SCIM 2.0, GitHub PR & WAF patches gated behind HTTP `409` HITL approval + Separation of Duties
- **Ready to Run Anywhere:** 12-tool stdio MCP server (`npx -y @adamblansett/ai-security-brain-mcp`) published to npm & the Official MCP Registry, plus prebuilt GHCR container images

Try the zero-signup attack-path simulator: https://adamblansett.com/tools/security-brain-simulator/
GitHub (MIT): https://github.com/adamblansett/ai-security-brain

#CyberSecurity #SelfHostedAI #OpenSource #DevSecOps #CloudSecurity #SIEM #SOC2 #HIPAA #MCP

---

## 4. X / Twitter Thread

**Tweet 1:**
Just shipped **AegisBrain v0.5.0** (MIT) — a self-hosted AI IT Security Brain uniting **Splunk HEC / Elastic ECS / Sentinel** SIEM alerts, **AWS / GCP / Azure / Okta / GitHub** posture collectors, SARIF 2.1.0 & SOC 2/HIPAA controls into one **PostgreSQL 16 + pgvector HNSW** graph.

No Neo4j. Zero-egress ready. Prebuilt GHCR images + 12-tool MCP on npm.

https://github.com/adamblansett/ai-security-brain

**Tweet 2:**
Why deterministic Dijkstra *before* the LLM?
Because LLMs shouldn't hallucinate blast radius.
AegisBrain computes exact attack paths, highest-centrality choke points & counterfactual What-If blast-radius drops first—then 5 specialist agents cite real node/edge IDs & SHA-256 evidence hashes.

**Tweet 3:**
Security invariants verified in CI on every PR:
- Live PostgreSQL 16 `FORCE ROW LEVEL SECURITY` (non-superuser role) + `pgvector` HNSW
- Opt-in OIDC (`RS256`/`ES256`) + XXE-proof SAML 2.0 (`defusedxml`) SSO
- PII-redacted SIEM ingest + SSRF-guarded collectors
- HTTP `409` HITL + Separation of Duties + SHA-256 hash-chained audit ledger

**Tweet 4:**
Run it in 60 seconds:
- 12-tool MCP server (npm + Official MCP Registry): `npx -y @adamblansett/ai-security-brain-mcp`
- GHCR images: `ghcr.io/adamblansett/ai-security-brain-{backend,frontend}:v0.5.0`
- Zero-signup browser simulator: https://adamblansett.com/tools/security-brain-simulator/
