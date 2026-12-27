"""Tests for AegisBrain v0.5.0: GCP/Azure collectors, SIEM ingest, and OIDC/SAML 2.0 SSO."""

from __future__ import annotations

import base64
import json
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from httpx import AsyncClient

from app.connectors.pull_collectors import pull_azure_posture, pull_gcp_posture
from app.core.config import get_settings
from app.core.security import issue_token
from app.db.session import get_session_factory


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_to_b64url(val: int, length: int | None = None) -> str:
    size = length or max(1, (val.bit_length() + 7) // 8)
    return _b64url(val.to_bytes(size, "big"))


def _sign_rs256_jwt(
    private_key: rsa.RSAPrivateKey,
    payload: dict[str, Any],
    *,
    kid: str = "rsa-key-1",
    alg: str = "RS256",
) -> str:
    header = {"alg": alg, "typ": "JWT", "kid": kid}
    h_b64 = _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{h_b64}.{p_b64}.{_b64url(sig)}"


def _sign_es256_jwt(private_key: ec.EllipticCurvePrivateKey, payload: dict[str, Any]) -> str:
    header = {"alg": "ES256", "typ": "JWT", "kid": "ec-key-1"}
    h_b64 = _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    der_sig = private_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{h_b64}.{p_b64}.{_b64url(raw_sig)}"


def _build_saml_response(
    *,
    issuer: str = "https://idp.example.com/saml",
    audience: str = "urn:aegisbrain:sp",
    name_id: str = "carol.approver@acme.io",
    groups: list[str] | None = None,
    tenant_id: str | None = None,
    not_before_delta_sec: int = -30,
    not_on_or_after_delta_sec: int = 300,
) -> str:
    now = datetime.now(UTC)
    nb = (now + timedelta(seconds=not_before_delta_sec)).strftime("%Y-%m-%dT%H:%M:%SZ")
    noa = (now + timedelta(seconds=not_on_or_after_delta_sec)).strftime("%Y-%m-%dT%H:%M:%SZ")
    grp_values = "".join(
        f"<saml:AttributeValue>{g}</saml:AttributeValue>"
        for g in (groups if groups is not None else ["aegis-approvers"])
    )
    tid_attr = (
        '<saml:Attribute Name="tenant_id">'
        f"<saml:AttributeValue>{tenant_id}</saml:AttributeValue>"
        "</saml:Attribute>"
        if tenant_id
        else ""
    )
    return (
        '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
        'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp1" Version="2.0">'
        f"<saml:Issuer>{issuer}</saml:Issuer>"
        '<saml:Assertion ID="_assert1" Version="2.0">'
        f"<saml:Issuer>{issuer}</saml:Issuer>"
        f"<saml:Subject><saml:NameID>{name_id}</saml:NameID></saml:Subject>"
        f'<saml:Conditions NotBefore="{nb}" NotOnOrAfter="{noa}">'
        f"<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>"
        "</saml:Conditions>"
        "<saml:AttributeStatement>"
        f'<saml:Attribute Name="groups">{grp_values}</saml:Attribute>'
        f"{tid_attr}"
        "</saml:AttributeStatement>"
        "</saml:Assertion>"
        "</samlp:Response>"
    )


async def test_gcp_and_azure_pull_collectors_offline_and_live(client: AsyncClient) -> None:
    await client.post("/api/v1/seed/demo")
    tenants = (await client.get("/api/v1/tenants")).json()
    tenant = tenants[0]
    tenant_id = tenant["id"]

    # 1. Offline / dry-run API pulls for GCP and Azure
    gcp_dry = await client.post(
        "/api/v1/collectors/gcp/pull",
        json={"tenant_id": tenant_id, "dry_run": True},
    )
    assert gcp_dry.status_code == 200
    gcp_body = gcp_dry.json()
    assert gcp_body["provider"] == "gcp"
    assert gcp_body["mode"] == "dry_run"
    assert gcp_body["public_buckets"] == 1
    assert gcp_body["privileged_bindings"] == 1
    assert gcp_body["nodes_upserted"] >= 3
    assert gcp_body["edges_upserted"] >= 2

    azure_dry = await client.post(
        "/api/v1/collectors/azure/pull",
        json={"tenant_id": tenant_id, "dry_run": True},
    )
    assert azure_dry.status_code == 200
    az_body = azure_dry.json()
    assert az_body["provider"] == "azure"
    assert az_body["mode"] == "dry_run"
    assert az_body["public_storage_accounts"] == 1
    assert az_body["privileged_assignments"] == 1
    assert az_body["nodes_upserted"] >= 3
    assert az_body["edges_upserted"] >= 2

    # Drift scan should surface both public GCP GCS bucket and public Azure Blob Storage
    drift = (await client.post("/api/v1/drift/scan", json={"tenant_id": tenant_id})).json()
    finding_titles = " ".join(f["title"] for f in drift["findings"])
    assert "gs://prod-customer-exports" in finding_titles
    assert "stprodcustomerblobs.blob.core.windows.net" in finding_titles

    # 2. SSRF protection when vaulting GCP / Azure collector credentials
    ssrf_cred = await client.post(
        "/api/v1/connectors/gcp-posture-collector/credentials",
        json={
            "tenant_id": tenant_id,
            "api_token": "gcp_sa_oauth_token_123456",
            "endpoint_url": "http://169.254.169.254/computeMetadata/v1/",
        },
    )
    assert ssrf_cred.status_code == 400

    # 3. Vault valid HTTPS credentials and execute live pull with MockTransport
    ok_gcp_cred = await client.post(
        "/api/v1/connectors/gcp-posture-collector/credentials",
        json={
            "tenant_id": tenant_id,
            "api_token": "gcp_sa_oauth_token_123456",
            "endpoint_url": "https://cloudasset.example.com/v1/posture",
        },
    )
    assert ok_gcp_cred.status_code == 201

    ok_az_cred = await client.post(
        "/api/v1/connectors/azure-posture-collector/credentials",
        json={
            "tenant_id": tenant_id,
            "api_token": "azure_entra_bearer_987654",
            "endpoint_url": "https://management.example.com/azure/posture",
        },
    )
    assert ok_az_cred.status_code == 201

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("authorization", "").startswith("Bearer ")
        if "cloudasset.example.com" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "iam_bindings": [
                        {
                            "role": "roles/iam.securityAdmin",
                            "members": ["serviceAccount:ci-bot@acme-prod.iam.gserviceaccount.com"],
                        }
                    ],
                    "buckets": [
                        {
                            "name": "acme-live-gcs-public",
                            "iam_members": ["allAuthenticatedUsers"],
                            "contains_pii": True,
                        }
                    ],
                },
            )
        if "management.example.com" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "roleAssignments": [
                        {
                            "principalName": "entra-breakglass@acme.onmicrosoft.com",
                            "principalType": "User",
                            "roleDefinitionName": "Global Administrator",
                            "mfaEnabled": False,
                        }
                    ],
                    "storageAccounts": [
                        {
                            "name": "stacmelivepublic",
                            "properties": {"allowBlobPublicAccess": True},
                            "contains_pii": True,
                        }
                    ],
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(_mock_handler)
    factory = get_session_factory()
    async with factory() as session:
        gcp_live = await pull_gcp_posture(
            session,
            settings=get_settings(),
            tenant_id=tenant_id,
            tenant_slug=tenant["slug"],
            actor_id="tester",
            dry_run=False,
            transport=transport,
        )
        assert gcp_live["mode"] == "live_pull"
        assert gcp_live["public_buckets"] == 1
        assert gcp_live["privileged_bindings"] == 1

        az_live = await pull_azure_posture(
            session,
            settings=get_settings(),
            tenant_id=tenant_id,
            tenant_slug=tenant["slug"],
            actor_id="tester",
            dry_run=False,
            transport=transport,
        )
        assert az_live["mode"] == "live_pull"
        assert az_live["public_storage_accounts"] == 1
        assert az_live["privileged_assignments"] == 1


async def test_siem_ingest_splunk_elastic_sentinel_pii_safe_and_tenant_scoped(
    client: AsyncClient,
) -> None:
    await client.post("/api/v1/seed/demo")
    tenants = (await client.get("/api/v1/tenants")).json()
    tid_a, tid_b = tenants[0]["id"], tenants[1]["id"]
    secret = get_settings().auth_secret_key

    # 1. Splunk HEC ingest with embedded PII (email, IP, SSN, AWS key)
    splunk_payload = {
        "time": 1766850000,
        "host": "prod-api-01",
        "sourcetype": "splunk:es:notable",
        "event": {
            "sid": "splunk-evt-101",
            "search_name": (
                "Suspicious AWS Key AKIAIOSFODNN7EXAMPLE used by "
                "alice@acme.io ssn 123-45-6789"
            ),
            "severity": "critical",
            "dest": "prod-api-01",
            "user": "alice@acme.io",
            "src_ip": "198.51.100.77",
            "mitre_attack_id": ["T1078", "T1552"],
        },
    }
    splunk_resp = await client.post(
        "/api/v1/ingest/siem",
        json={
            "tenant_id": tid_a,
            "provider": "splunk_hec",
            "payload": splunk_payload,
        },
    )
    assert splunk_resp.status_code == 200
    sp = splunk_resp.json()
    assert sp["provider"] == "splunk_hec"
    assert sp["events_ingested"] == 1
    assert sp["nodes_upserted"] == 4  # alert + asset + identity + ioc
    assert sp["edges_upserted"] == 3
    assert sp["pii_redactions"] >= 4
    assert len(sp["evidence_hashes"][0]) == 64

    # Deterministic evidence hash on replay
    splunk_replay = await client.post(
        "/api/v1/ingest/siem",
        json={
            "tenant_id": tid_a,
            "provider": "splunk_hec",
            "payload": splunk_payload,
        },
    )
    assert splunk_replay.json()["evidence_hashes"][0] == sp["evidence_hashes"][0]

    # 2. Elastic ECS hits/_source ingest
    elastic_resp = await client.post(
        "/api/v1/ingest/siem",
        json={
            "tenant_id": tid_a,
            "provider": "elastic_ecs",
            "payload": {
                "hits": {
                    "hits": [
                        {
                            "_id": "ecs-99",
                            "_source": {
                                "ecs": {"version": "8.11.0"},
                                "kibana": {
                                    "alert": {
                                        "rule": {"name": "Kubernetes Secret Enumeration"},
                                        "severity": "high",
                                        "risk_score": 84,
                                    }
                                },
                                "host": {"name": "k8s-worker-04"},
                                "user": {"name": "svc-deployer"},
                                "source": {"ip": "203.0.113.42"},
                                "threat": {"technique": {"id": ["T1552.007"]}},
                            },
                        }
                    ]
                }
            },
        },
    )
    assert elastic_resp.status_code == 200
    el = elastic_resp.json()
    assert el["provider"] == "elastic_ecs"
    assert el["events_ingested"] == 1
    assert el["findings"][0]["mitre_techniques"] == ["T1552.007"]

    # 3. Microsoft Sentinel incident ingest with entities
    sentinel_resp = await client.post(
        "/api/v1/ingest/siem",
        json={
            "tenant_id": tid_a,
            "provider": "sentinel",
            "payload": {
                "workspaceName": "acme-sentinel-prod",
                "object": {
                    "properties": {
                        "incidentNumber": 4092,
                        "title": "Entra Conditional Access Bypass Attempt",
                        "severity": "High",
                        "techniques": ["T1078.004"],
                        "entities": [
                            {"kind": "Account", "properties": {"accountName": "bob@acme.io"}},
                            {"kind": "Host", "properties": {"hostName": "az-jumpbox-01"}},
                            {"kind": "IP", "properties": {"address": "192.0.2.88"}},
                            {
                                "kind": "AzureResource",
                                "properties": {"resourceId": "/subscriptions/sub1/storage/stprod"},
                            },
                        ],
                    }
                },
            },
        },
    )
    assert sentinel_resp.status_code == 200
    sn = sentinel_resp.json()
    assert sn["provider"] == "sentinel"
    assert sn["nodes_upserted"] == 5  # alert + host + account + ip + azure resource
    assert sn["edges_upserted"] == 4

    # Verify NO raw PII/secrets leaked into persisted graph labels or attributes
    graph = (await client.get(f"/api/v1/graph?tenant_id={tid_a}")).json()
    serialized = json.dumps(graph)
    for sensitive in (
        "AKIAIOSFODNN7EXAMPLE",
        "alice@acme.io",
        "bob@acme.io",
        "123-45-6789",
        "198.51.100.77",
        "203.0.113.42",
        "192.0.2.88",
    ):
        assert sensitive not in serialized

    # 4. Unsupported provider returns 400; tenant-scoped token rejected on wrong tenant (403)
    bad_prov = await client.post(
        "/api/v1/ingest/siem",
        json={"tenant_id": tid_a, "provider": "unknown_siem", "payload": {"event": {}}},
    )
    assert bad_prov.status_code == 400

    token_a = issue_token("analyst-a", "analyst", secret, tenant_id=tid_a)
    cross_tenant = await client.post(
        "/api/v1/ingest/siem",
        headers={"Authorization": f"Bearer {token_a}"},
        json={"tenant_id": tid_b, "provider": "splunk_hec", "payload": {"event": {"message": "x"}}},
    )
    assert cross_tenant.status_code == 403


async def test_sso_disabled_by_default_and_oidc_rs256_es256_validation(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    await client.post("/api/v1/seed/demo")
    tenants = (await client.get("/api/v1/tenants")).json()
    tenant_id = tenants[0]["id"]

    # 1. Default SSO_ENABLED=false leaves existing auth untouched and blocks /auth/sso/exchange
    cfg_off = await client.get("/api/v1/auth/sso/config")
    assert cfg_off.status_code == 200
    assert cfg_off.json()["sso_enabled"] is False

    blocked = await client.post(
        "/api/v1/auth/sso/exchange",
        json={"protocol": "oidc", "id_token": "a.b.c"},
    )
    assert blocked.status_code == 403

    # 2. Configure OIDC RS256 via JWKS + ES256 via PEM public key
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pub_nums = rsa_priv.public_key().public_numbers()
    jwks = {
        "keys": [
            {
                "kty": "RSA",
                "kid": "rsa-key-1",
                "use": "sig",
                "alg": "RS256",
                "n": _int_to_b64url(rsa_pub_nums.n),
                "e": _int_to_b64url(rsa_pub_nums.e),
            }
        ]
    }
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    ec_pub_pem = (
        ec_priv.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )

    monkeypatch.setenv("SSO_ENABLED", "true")
    monkeypatch.setenv("SSO_OIDC_ISSUER", "https://idp.acme.example")
    monkeypatch.setenv("SSO_OIDC_AUDIENCE", "aegisbrain-prod")
    monkeypatch.setenv("SSO_OIDC_JWKS_JSON", json.dumps(jwks))
    monkeypatch.setenv("SSO_OIDC_PUBLIC_KEY_PEM", ec_pub_pem)
    get_settings.cache_clear()

    try:
        cfg_on = (await client.get("/api/v1/auth/sso/config")).json()
        assert cfg_on["sso_enabled"] is True
        assert cfg_on["oidc"]["configured"] is True
        assert "BEGIN PUBLIC KEY" not in json.dumps(cfg_on)
        assert "rsa-key-1" not in json.dumps(cfg_on)

        now = int(time.time())
        # Valid RS256 token with multiple groups -> picks highest-privilege role (sec_approver)
        rs_token = _sign_rs256_jwt(
            rsa_priv,
            {
                "iss": "https://idp.acme.example",
                "aud": "aegisbrain-prod",
                "sub": "alice-oidc",
                "preferred_username": "alice.sec@acme.io",
                "groups": ["aegis-viewers", "aegis-approvers"],
                "exp": now + 600,
            },
        )
        ex_rs = await client.post(
            "/api/v1/auth/sso/exchange",
            json={"protocol": "oidc", "id_token": rs_token, "tenant_id": tenant_id},
        )
        assert ex_rs.status_code == 200
        rs_session = ex_rs.json()
        assert rs_session["actor_id"] == "alice.sec@acme.io"
        assert rs_session["role"] == "sec_approver"
        assert rs_session["tenant_id"] == tenant_id

        # Minted token works immediately with existing JWT auth!
        me = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {rs_session['access_token']}"},
        )
        assert me.status_code == 200
        assert me.json()["actor_id"] == "alice.sec@acme.io"
        assert me.json()["role"] == "sec_approver"

        # Valid ES256 token with unmapped group -> falls back to sso_default_role ("viewer")
        es_token = _sign_es256_jwt(
            ec_priv,
            {
                "iss": "https://idp.acme.example",
                "aud": ["other-app", "aegisbrain-prod"],
                "sub": "bob-es256",
                "groups": ["unmapped-group"],
                "exp": now + 600,
            },
        )
        ex_es = await client.post(
            "/api/v1/auth/sso/exchange",
            json={"protocol": "oidc", "id_token": es_token, "tenant_id": tenant_id},
        )
        assert ex_es.status_code == 200
        assert ex_es.json()["role"] == "viewer"

        # Expired OIDC token rejected (401)
        expired_tok = _sign_rs256_jwt(
            rsa_priv,
            {
                "iss": "https://idp.acme.example",
                "aud": "aegisbrain-prod",
                "sub": "alice-expired",
                "exp": now - 120,
            },
        )
        assert (
            await client.post(
                "/api/v1/auth/sso/exchange",
                json={"protocol": "oidc", "id_token": expired_tok},
            )
        ).status_code == 401

        # Wrong audience rejected (401)
        bad_aud_tok = _sign_rs256_jwt(
            rsa_priv,
            {
                "iss": "https://idp.acme.example",
                "aud": "wrong-audience",
                "sub": "alice-bad-aud",
                "exp": now + 600,
            },
        )
        assert (
            await client.post(
                "/api/v1/auth/sso/exchange",
                json={"protocol": "oidc", "id_token": bad_aud_tok},
            )
        ).status_code == 401

        # Wrong issuer rejected (401)
        bad_iss_tok = _sign_rs256_jwt(
            rsa_priv,
            {
                "iss": "https://evil.example",
                "aud": "aegisbrain-prod",
                "sub": "alice-bad-iss",
                "exp": now + 600,
            },
        )
        assert (
            await client.post(
                "/api/v1/auth/sso/exchange",
                json={"protocol": "oidc", "id_token": bad_iss_tok},
            )
        ).status_code == 401

        # Algorithm confusion (alg=none) rejected (401)
        none_payload = json.dumps(
            {
                "iss": "https://idp.acme.example",
                "aud": "aegisbrain-prod",
                "sub": "evil",
                "exp": now + 600,
            }
        ).encode()
        none_tok = f"{_b64url(b'{\"alg\":\"none\",\"typ\":\"JWT\"}')}.{_b64url(none_payload)}."
        assert (
            await client.post(
                "/api/v1/auth/sso/exchange",
                json={"protocol": "oidc", "id_token": none_tok},
            )
        ).status_code == 401
    finally:
        monkeypatch.delenv("SSO_ENABLED", raising=False)
        monkeypatch.delenv("SSO_OIDC_ISSUER", raising=False)
        monkeypatch.delenv("SSO_OIDC_AUDIENCE", raising=False)
        monkeypatch.delenv("SSO_OIDC_JWKS_JSON", raising=False)
        monkeypatch.delenv("SSO_OIDC_PUBLIC_KEY_PEM", raising=False)
        get_settings.cache_clear()


async def test_saml2_sso_validation_and_xxe_rejection(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    await client.post("/api/v1/seed/demo")
    tenants = (await client.get("/api/v1/tenants")).json()
    tenant_id = tenants[0]["id"]

    monkeypatch.setenv("SSO_ENABLED", "true")
    monkeypatch.setenv("SSO_SAML_IDP_ENTITY_ID", "https://idp.example.com/saml")
    monkeypatch.setenv("SSO_SAML_SP_ENTITY_ID", "urn:aegisbrain:sp")
    get_settings.cache_clear()

    try:
        # 1. Valid base64-encoded SAML 2.0 response mints scoped AegisBrain JWT
        valid_xml = _build_saml_response(
            groups=["aegis-analysts"],
            tenant_id=tenant_id,
        )
        b64_xml = base64.b64encode(valid_xml.encode("utf-8")).decode("ascii")
        ok = await client.post(
            "/api/v1/auth/sso/exchange",
            json={"protocol": "saml2", "saml_response": b64_xml},
        )
        assert ok.status_code == 200
        sess = ok.json()
        assert sess["protocol"] == "saml2"
        assert sess["actor_id"] == "carol.approver@acme.io"
        assert sess["role"] == "analyst"
        assert sess["tenant_id"] == tenant_id

        # 2. Expired NotOnOrAfter rejected (401)
        expired_xml = _build_saml_response(not_on_or_after_delta_sec=-120)
        assert (
            await client.post(
                "/api/v1/auth/sso/exchange",
                json={"protocol": "saml2", "saml_response": expired_xml},
            )
        ).status_code == 401

        # 3. Bad Audience rejected (401)
        bad_aud_xml = _build_saml_response(audience="urn:other-sp")
        assert (
            await client.post(
                "/api/v1/auth/sso/exchange",
                json={"protocol": "saml2", "saml_response": bad_aud_xml},
            )
        ).status_code == 401

        # 4. Bad Issuer rejected (401)
        bad_iss_xml = _build_saml_response(issuer="https://rogue-idp.example.com")
        assert (
            await client.post(
                "/api/v1/auth/sso/exchange",
                json={"protocol": "saml2", "saml_response": bad_iss_xml},
            )
        ).status_code == 401

        # 5. XXE external entity payload MUST be rejected (400)
        xxe_xml = (
            '<?xml version="1.0"?>'
            '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">'
            "<saml:Issuer>https://idp.example.com/saml</saml:Issuer>"
            "<saml:Subject><saml:NameID>&xxe;</saml:NameID></saml:Subject>"
            "</saml:Assertion>"
        )
        xxe_resp = await client.post(
            "/api/v1/auth/sso/exchange",
            json={"protocol": "saml2", "saml_response": xxe_xml},
        )
        assert xxe_resp.status_code == 400
        assert "XXE" in xxe_resp.json()["detail"] or "DTD" in xxe_resp.json()["detail"]

        # 6. Billion Laughs entity expansion payload MUST be rejected (400)
        billion_laughs = (
            '<?xml version="1.0"?>'
            '<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;">]>'
            '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">'
            "<saml:Subject><saml:NameID>&lol2;</saml:NameID></saml:Subject>"
            "</saml:Assertion>"
        )
        bl_resp = await client.post(
            "/api/v1/auth/sso/exchange",
            json={"protocol": "saml2", "saml_response": billion_laughs},
        )
        assert bl_resp.status_code == 400

        # Audit chain remains cryptographically valid after all SSO exchanges
        audit = (await client.get("/api/v1/audit/verify")).json()
        assert audit["valid"] is True
    finally:
        monkeypatch.delenv("SSO_ENABLED", raising=False)
        monkeypatch.delenv("SSO_SAML_IDP_ENTITY_ID", raising=False)
        monkeypatch.delenv("SSO_SAML_SP_ENTITY_ID", raising=False)
        get_settings.cache_clear()
