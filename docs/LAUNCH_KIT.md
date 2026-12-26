# AegisBrain Launch Distribution Kit

Ready-to-post copy for launching **AegisBrain (`adamblansett/ai-security-brain`)** — zero hosting fee required.

---

## 1. Show HN (Hacker News)

**Title:**
`Show HN: AegisBrain – Open-source AI IT Security Brain on Postgres + pgvector`

**Text:**
I built AegisBrain (MIT) to solve a problem I kept seeing across security audits: SIEM alerts, IAM/SCIM access, cloud bucket policies, leaked `.env` secrets, and SOC 2/HIPAA controls all live in disconnected tools. None of them tell you the single choke point that collapses 4 attack paths into your PII database.

Two architectural bets I made:
1. **PostgreSQL 16 + pgvector instead of Neo4j:** Keeps self-hosted/air-gapped VPC deployments to one database, enables `FORCE ROW LEVEL SECURITY` for multi-tenant MSP setups, and puts graph snapshots, approvals, and SHA-256 hash-chained `audit_events` inside the same ACID transaction.
2. **Deterministic Dijkstra math before any LLM runs:** LLMs never invent blast radius or attack hops. A weighted Dijkstra solver finds the exact paths and choke points first; a 5-agent loop cites real node/edge IDs and evidence hashes, and generated Terraform/SCIM 2.0/GitHub PR/WAF patches are dry-run gated behind HTTP `409` HITL approvals + Separation of Duties.

Includes a 7-tab live-SSE React control plane with counterfactual What-If choke-point simulation, live read-only GitHub/AWS/Okta pull collectors, Policy-as-Code drift rules, SARIF 2.1.0 ingest & export, Slack/Discord/PagerDuty outbound alerting, vaulted connector credentials, CI-proven PostgreSQL 16 + `pgvector` HNSW & `FORCE RLS`, Helm chart with zero-egress NetworkPolicy, QLoRA synthetic-data verifier for Qwen2.5-7B/14B, and a 10-tool stdio MCP server.

- GitHub: https://github.com/adamblansett/ai-security-brain
- Zero-signup browser simulator: https://adamblansett.com/tools/security-brain-simulator/
- Architecture write-up: https://adamblansett.com/blog/building-open-source-ai-it-security-brain-knowledge-graph-pgvector-mcp/

Would love feedback on the ontology, choke-point weighting, or connectors you'd prioritize next.

---

## 2. LinkedIn Post

Most security teams don't have a *detection* problem—they have a *correlation* problem.

SIEM alerts, IAM/SCIM permissions, cloud exposure, leaked repo secrets, and SOC 2/HIPAA controls live in 5 different dashboards.

Today I released **AegisBrain v0.4.0** (MIT open-source): an AI IT Security Brain built on **PostgreSQL 16 + pgvector HNSW** instead of a separate graph DB.

What makes it safe for real production teams:
- Deterministic Dijkstra attack-path, choke-point & counterfactual **What-If** simulation runs *before* any LLM touches an incident
- Live read-only **GitHub, AWS IAM/S3 & Okta SCIM 2.0** pull collectors + **SARIF 2.1.0** ingest & export for GitHub Code Scanning
- Custom **Policy-as-Code** drift rules + **Live SSE** Control Plane + SSRF-guarded **Slack / Discord / PagerDuty** alerting
- CI-verified PostgreSQL 16 `FORCE ROW LEVEL SECURITY` cross-tenant isolation & `pgvector` HNSW search
- 5-agent investigation loop grounded in exact node/edge IDs & SHA-256 evidence hashes
- Dry-run Terraform HCL, SCIM 2.0 BulkRequest, GitHub PR & WAF patches gated behind HTTP `409` HITL approval + Separation of Duties
- 10-tool stdio MCP server for Claude Desktop, Cursor & Antigravity

Try the zero-signup attack-path simulator: https://adamblansett.com/tools/security-brain-simulator/
GitHub (MIT): https://github.com/adamblansett/ai-security-brain

#CyberSecurity #SelfHostedAI #OpenSource #DevSecOps #SOC2 #HIPAA #MCP

---

## 3. X / Twitter Thread

**Tweet 1:**
I just open-sourced **AegisBrain v0.4.0** (MIT) — an AI IT Security Brain that fuses SIEM alerts, GitHub/AWS/Okta pull collectors, SARIF 2.1.0 scans, Policy-as-Code drift & SOC 2/HIPAA compliance into one PostgreSQL 16 + `pgvector` HNSW knowledge graph.

No Neo4j. No blind shell execution. Zero-egress ready.

https://github.com/adamblansett/ai-security-brain

**Tweet 2:**
Why deterministic Dijkstra *before* the LLM?
Because LLMs shouldn't guess blast radius.
AegisBrain computes exact attack paths, highest-centrality choke points & counterfactual What-If blast-radius drops first. Then 5 specialist agents cite real node/edge IDs & SHA-256 evidence hashes.

**Tweet 3:**
Every fix (Terraform HCL, SCIM 2.0 BulkRequest, GitHub PR, WAF rule) is dry-run staged behind:
- Static unsafe-pattern blocking
- HTTP `409` HITL approval
- Separation of Duties (no self-approval)
- SHA-256 hash-chained audit ledger

**Tweet 4:**
v0.4.0 also ships:
- Live SSE Control Plane + Slack / Discord / PagerDuty outbound alerts
- Read-only GitHub, AWS IAM/S3 & Okta SCIM 2.0 pull collectors + vaulted credentials
- Custom Policy-as-Code drift rules + SARIF 2.1.0 export for CI / Code Scanning
- CI-proven Postgres 16 `FORCE RLS` + `pgvector` HNSW + zero-egress Helm chart
- 10-tool stdio MCP server

Try the free simulator: https://adamblansett.com/tools/security-brain-simulator/

---

## 4. `r/selfhosted` & `r/LocalLLaMA`

**Title:**
`AegisBrain v0.4.0 (MIT): Self-hosted AI IT Security Brain on Postgres + pgvector HNSW, Ollama/vLLM, and MCP`

**Body:**
Built a self-hosted, privacy-first IT security brain designed specifically so small/regulated teams don't need Neo4j or cloud LLM APIs:
- `docker compose up` brings up `pgvector/pgvector:pg16`, Redis, FastAPI, live-SSE React control plane, and an optional local `ollama` profile
- Hard `LLM_ALLOW_CLOUD=false` / `zero_egress` mode + CI-verified `FORCE ROW LEVEL SECURITY` + PBKDF2/HMAC vaulted credentials for multi-tenant MSPs
- Live read-only GitHub, AWS IAM/S3 & Okta SCIM pull collectors, custom Policy-as-Code drift rules, SARIF 2.1.0 ingest/export, and Slack/Discord/PagerDuty webhooks
- Deterministic attack-path + counterfactual What-If solver + 5-agent grounded investigation + dry-run Terraform/SCIM/PR patches gated behind HTTP `409` HITL approvals
- Includes a zero-PII synthetic dataset generator & 4-bit NF4 QLoRA config (`Qwen2.5-7B/14B`) targeting 16–24 GB VRAM GPUs
- Ships a zero-dep 10-tool stdio MCP server

Repo: https://github.com/adamblansett/ai-security-brain
Browser simulator (no signup): https://adamblansett.com/tools/security-brain-simulator/
