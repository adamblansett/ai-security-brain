# AegisBrain (AI IT Security Brain) — Architecture Specification

## Design Goal

Fuse fragmented IT, SOC, cloud, identity, code, and compliance signals into a single continuously reasoning **Security Knowledge Graph**—without requiring Neo4j or sacrificing air-gapped privacy.

```mermaid
flowchart LR
    subgraph Ingest["Ingestion Layer"]
        A["Mode A: Vault-Authenticated Adapters (ai-soc-analyst, ai-it-admin, ai-compliance-auditor, ai-data-governance, code-audit)"]
        B["Mode B: Native SARIF 2.1.0, Cloud IAM Snapshots, GitHub/CI & Alertmanager Webhooks"]
        C["8-Tool MCP Sensor Mesh"]
    end

    subgraph Core["PostgreSQL 16 + pgvector Core"]
        G["Knowledge Graph (11 node kinds, 8 edge kinds)"]
        S["Deterministic Dijkstra Attack-Path, Choke-Point & What-If Solver"]
        AG["5-Agent Grounded Investigation Pipeline"]
        D["Drift Brain & Dry-Run Patch Synthesizer"]
    end

    subgraph Gov["Governance Gate"]
        H["HTTP 409 HITL + Separation of Duties"]
        AU["SHA-256 Hash-Chained Audit Log"]
    end

    A --> G
    B --> G
    C --> G
    G --> S --> AG --> H --> AU
    G --> D --> H
```

## Persistence Schema (11 Tenant-Scoped Tables)

1. `tenants` — Edition (`enterprise_vpc`, `msp_vciso`, `startup_saas`), optional `parent_msp_id`, and `llm_egress_policy` (`zero_egress`, `redacted_cloud`, `hybrid`).
2. `graph_nodes` — Canonical security entities with `risk_score`, `crown_jewel`, JSON attributes, and semantic embedding vector.
3. `graph_edges` — Directed risk/access relationships (`HAS_ACCESS`, `CAN_ASSUME`, `HOSTS`, `EXPOSES`, `VIOLATES_CONTROL`, `TRIGGERED_BY`, `CONTAINS_PII`, `DEPENDS_ON`) with `weight`, `exploitability`, and evidence hash.
4. `graph_snapshots` — Immutable SHA-256 digest checkpoints of graph state.
5. `attack_paths` — Ranked multi-hop chains from exposed/alert entry nodes to crown jewels, plus choke-point centrality metrics.
6. `investigations` — 5-agent grounded traces citing exact node/edge IDs, MITRE ATT&CK IDs, and compliance controls.
7. `drift_findings` — Rule-based posture drift detections across IAM, SCIM, CI/CD, TLS, and compliance.
8. `remediation_patches` — Staged dry-run `terraform_hcl`, `scim_bulk`, `github_pr`, and `waf_rule` diffs with rollback plans and SHA-256 content digests.
9. `approval_requests` — HTTP `409`-enforced HITL approval queue supporting Separation of Duties.
10. `audit_events` — Append-only SHA-256 hash-chained log (`entry_hash = sha256(prev_hash + canonical_payload)`).
11. `connector_credentials` — Per-tenant PBKDF2 + SHA256-CTR + HMAC-SHA256 vaulted connector tokens and endpoints protected by `FORCE ROW LEVEL SECURITY`.

## Production Security Invariants

1. **PostgreSQL Row-Level Security enforced:** Every tenant-scoped table has `FORCE ROW LEVEL SECURITY` (`0002_postgres_rls`, `0003_connector_credentials`) and binds session-local `app.current_tenant_id` via `set_rls_tenant_context()`.
2. **Fail-fast production config:** `validate_production_security()` rejects weak/default `AUTH_SECRET_KEY`, `VAULT_MASTER_KEY`, or wildcard `*` CORS in `APP_ENV=production`.
3. **Zero blind shell execution:** No `subprocess` execution exists inside `backend/app/`; generated patches are verified statically for dangerous patterns (`rm -rf`, `curl | bash`, `0.0.0.0/0`, `DROP DATABASE`, etc.).
4. **Pure-stdlib authenticated credential vault:** Derives separate encryption and MAC keys with PBKDF2-HMAC-SHA256, encrypts via SHA-256 CTR stream, and authenticates with HMAC-SHA256 (`hmac.compare_digest`).
5. **Cloud egress lockdown:** `LLM_ALLOW_CLOUD=false` or tenant `zero_egress` blocks all external LLM calls; when enabled, `redact_pii_and_secrets()` scrubs PEM keys, cloud tokens, JWTs, SSNs, emails, and IPv4 addresses before egress.
6. **Non-root containers:** Both backend and Nginx frontend images run as unprivileged users with live/ready probes.
