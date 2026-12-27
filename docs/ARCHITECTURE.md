# AegisBrain (AI IT Security Brain) — Architecture Specification

## Design Goal

Fuse fragmented IT, SOC, cloud, identity, code, and compliance signals into a single continuously reasoning **Security Knowledge Graph**—without requiring Neo4j or sacrificing air-gapped privacy.

```mermaid
flowchart LR
    subgraph Ingest["Ingestion Layer"]
        A["Mode A: Vault-Authenticated Adapters (ai-soc-analyst, ai-it-admin, ai-compliance-auditor, ai-data-governance, code-audit)"]
        B["Mode B: Live Pull Collectors (GitHub, AWS IAM, Okta SCIM, GCP, Azure) + SIEM Ingest (Splunk HEC, Elastic ECS, Sentinel) + SARIF 2.1.0 & HMAC Webhooks"]
        C["12-Tool Stdio MCP Sensor Mesh"]
    end

    subgraph Core["PostgreSQL 16 + pgvector HNSW Core"]
        G["Knowledge Graph (11 node kinds, 8 edge kinds, vector(64) HNSW)"]
        S["Deterministic Dijkstra Attack-Path, Choke-Point & What-If Solver"]
        AG["5-Agent Grounded Investigation Pipeline"]
        D["Built-in + Policy-as-Code Drift Brain, SARIF 2.1.0 Export & Patch Synthesizer"]
    end

    subgraph Gov["Governance, SSO & Realtime Gate"]
        SSO["Opt-In Enterprise SSO (OIDC RS256/ES256 + XXE-Hardened SAML 2.0)"]
        H["HTTP 409 HITL + Separation of Duties"]
        AU["SHA-256 Hash-Chained Audit Log + Live SSE & Slack/Discord/PagerDuty Alerts"]
    end

    A --> G
    B --> G
    C --> G
    SSO --> H
    G --> S --> AG --> H --> AU
    G --> D --> H
```

## Persistence Schema (13 Tenant-Scoped Tables)

1. `tenants` — Edition (`enterprise_vpc`, `msp_vciso`, `startup_saas`), optional `parent_msp_id`, and `llm_egress_policy` (`zero_egress`, `redacted_cloud`, `hybrid`).
2. `graph_nodes` — Canonical security entities with `risk_score`, `crown_jewel`, JSON attributes, and native `pgvector` `vector(64)` HNSW cosine index on PostgreSQL.
3. `graph_edges` — Directed risk/access relationships (`HAS_ACCESS`, `CAN_ASSUME`, `HOSTS`, `EXPOSES`, `VIOLATES_CONTROL`, `TRIGGERED_BY`, `CONTAINS_PII`, `DEPENDS_ON`) with `weight`, `exploitability`, and evidence hash.
4. `graph_snapshots` — Immutable SHA-256 digest checkpoints of graph state.
5. `attack_paths` — Ranked multi-hop chains from exposed/alert entry nodes to crown jewels, plus choke-point centrality metrics.
6. `investigations` — 5-agent grounded traces citing exact node/edge IDs, MITRE ATT&CK IDs, and compliance controls.
7. `drift_findings` — Rule-based and custom Policy-as-Code posture drift detections across IAM, SCIM, CI/CD, TLS, and compliance.
8. `remediation_patches` — Staged dry-run `terraform_hcl`, `scim_bulk`, `github_pr`, and `waf_rule` diffs with rollback plans and SHA-256 content digests.
9. `approval_requests` — HTTP `409`-enforced HITL approval queue supporting Separation of Duties.
10. `audit_events` — Append-only SHA-256 hash-chained log (`entry_hash = sha256(prev_hash + canonical_payload)`).
11. `connector_credentials` — Per-tenant PBKDF2 + SHA256-CTR + HMAC-SHA256 vaulted connector & pull-collector tokens protected by `FORCE ROW LEVEL SECURITY`.
12. `drift_policies` — Tenant-defined Policy-as-Code custom drift rules evaluated alongside built-in `BRAIN-*` rules.
13. `alert_channels` — SSRF-guarded Slack, Discord, PagerDuty, and HMAC generic webhook alert destinations.

## Production Security Invariants

1. **PostgreSQL Row-Level Security enforced & CI-proven:** Every tenant-scoped table has `FORCE ROW LEVEL SECURITY` (`0002`–`0004`). Container startup runs `alembic upgrade head` via `backend/entrypoint.sh` before `uvicorn` serves requests, and `init_db()` refuses to fall back to `create_all()` on PostgreSQL. Authenticated requests authorize `actor.tenant_id` (or explicit cross-tenant `msp_admin`/`platform_admin` permissions) via `authorize_tenant_access()` before binding session-local `app.current_tenant_id` via `set_rls_tenant_context()`. Tenant-scoped list/read/write endpoints, approval listing/decisions, patch dispatch, policy deletion (accepting optional `tenant_id` query param or actor `tenant_id`), and `msp-rollup` (iterating per-tenant RLS context) bind RLS explicitly; `audit_events` maintains per-tenant SHA-256 hash chains verified under live `pgvector/pgvector:pg16` with a non-superuser role (`NOSUPERUSER NOBYPASSRLS`) in GitHub Actions CI (`postgres-pgvector-rls`).
2. **Fail-fast production config & opt-in Enterprise SSO:** `validate_production_security()` rejects weak/default `AUTH_SECRET_KEY`, `VAULT_MASTER_KEY`, or wildcard `*` CORS in `APP_ENV=production`. Enterprise SSO (`SSO_ENABLED=false` by default) validates OIDC `RS256`/`ES256` signatures (blocking `alg=none`/HS256 confusion), parses SAML 2.0 XML via `defusedxml` with DTD/entity declarations forbidden (anti-XXE / Billion Laughs), enforces `Issuer`/`Audience`/`NotOnOrAfter`, and maps IdP groups to AegisBrain RBAC roles.
3. **Zero blind shell execution:** No `subprocess` execution exists inside `backend/app/`; generated patches are verified statically for dangerous patterns (`rm -rf`, `curl | bash`, `0.0.0.0/0`, `DROP DATABASE`, etc.).
4. **Pure-stdlib authenticated credential vault & HTTPS transport:** Derives separate encryption and MAC keys with PBKDF2-HMAC-SHA256, encrypts via SHA-256 CTR stream, authenticates with HMAC-SHA256 (`hmac.compare_digest`), and enforces HTTPS whenever sending vaulted credentials or webhook secrets to non-loopback endpoints.
5. **Cloud egress lockdown & PII-safe SIEM ingest:** `LLM_ALLOW_CLOUD=false` or tenant `zero_egress` blocks all external LLM calls; `redact_pii_and_secrets()` scrubs PEM keys, cloud tokens, JWTs, SSNs, emails, and IPv4 addresses before cloud LLM egress and during Splunk HEC / Elastic ECS / Microsoft Sentinel ingestion.
6. **Non-root GHCR containers:** Both `ghcr.io/adamblansett/ai-security-brain-backend` and `ghcr.io/adamblansett/ai-security-brain-frontend` run as unprivileged users with live/ready probes.
