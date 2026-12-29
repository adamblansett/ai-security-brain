"""Tests for v0.6.0: K8s admission webhook, collector daemon, and MSP PDF/CSV reports."""

from __future__ import annotations

from httpx import AsyncClient

from app.reports.executive import render_executive_csv, render_executive_pdf


async def test_k8s_admission_webhook_enforce_and_audit_modes(client: AsyncClient) -> None:
    policies = await client.get("/api/v1/admission/policies")
    assert policies.status_code == 200
    assert policies.json()["policy_count"] == 6

    insecure_review = {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "req-insecure-1",
            "kind": {"kind": "Deployment"},
            "object": {
                "spec": {
                    "template": {
                        "spec": {
                            "hostNetwork": True,
                            "containers": [
                                {
                                    "name": "app",
                                    "image": "nginx:latest",
                                    "securityContext": {"privileged": True, "runAsUser": 0},
                                }
                            ],
                        }
                    }
                }
            },
        },
    }
    denied = await client.post("/api/v1/admission/validate?mode=enforce", json=insecure_review)
    assert denied.status_code == 200
    assert denied.json()["response"]["uid"] == "req-insecure-1"
    assert denied.json()["response"]["allowed"] is False
    assert denied.json()["response"]["status"]["code"] == 403
    assert len(denied.json()["response"]["warnings"]) >= 4

    audited = await client.post("/api/v1/admission/validate?mode=audit", json=insecure_review)
    assert audited.status_code == 200
    assert audited.json()["response"]["allowed"] is True
    assert len(audited.json()["response"]["warnings"]) >= 4

    hardened_review = {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "req-hardened-2",
            "kind": {"kind": "Deployment"},
            "object": {
                "spec": {
                    "template": {
                        "spec": {
                            "securityContext": {"runAsNonRoot": True, "runAsUser": 10001},
                            "containers": [
                                {
                                    "name": "app",
                                    "image": "ghcr.io/adamblansett/ai-security-brain-backend:0.6.0",
                                    "securityContext": {
                                        "privileged": False,
                                        "readOnlyRootFilesystem": True,
                                        "capabilities": {"drop": ["ALL"]},
                                    },
                                }
                            ],
                        }
                    }
                }
            },
        },
    }
    ok = await client.post("/api/v1/admission/validate?mode=enforce", json=hardened_review)
    assert ok.status_code == 200
    assert ok.json()["response"]["allowed"] is True


async def test_collector_scheduler_crud_toggle_and_run_now(client: AsyncClient) -> None:
    tenant_res = await client.post(
        "/api/v1/tenants", json={"slug": "sched-acme", "name": "Sched Acme"}
    )
    assert tenant_res.status_code == 201
    tenant_id = tenant_res.json()["id"]

    status_res = await client.get("/api/v1/collectors/daemon/status")
    assert status_res.status_code == 200
    assert status_res.json()["daemon_running"] is False

    create_res = await client.post(
        "/api/v1/collectors/schedules",
        json={
            "tenant_id": tenant_id,
            "provider": "github",
            "interval_seconds": 120,
            "enabled": True,
            "dry_run": True,
        },
    )
    assert create_res.status_code == 201
    sched_id = create_res.json()["id"]

    listed = await client.get(f"/api/v1/collectors/schedules?tenant_id={tenant_id}")
    assert listed.status_code == 200
    assert listed.json()["count"] == 1

    toggled = await client.post(f"/api/v1/collectors/schedules/{sched_id}/toggle")
    assert toggled.status_code == 200
    assert toggled.json()["enabled"] is False

    ran = await client.post(f"/api/v1/collectors/schedules/{sched_id}/run-now")
    assert ran.status_code == 200
    assert ran.json()["last_status"] == "ok"
    assert len(ran.json()["history"]) == 1


async def test_msp_executive_reports_json_csv_and_pdf(client: AsyncClient) -> None:
    tenant_res = await client.post(
        "/api/v1/tenants", json={"slug": "exec-co", "name": "=SUM(A1:A2) Evil Corp"}
    )
    assert tenant_res.status_code == 201
    tenant_id = tenant_res.json()["id"]

    json_res = await client.get(f"/api/v1/reports/executive.json?tenant_id={tenant_id}")
    assert json_res.status_code == 200
    assert json_res.json()["tenant_count"] == 1

    csv_res = await client.get(f"/api/v1/reports/executive.csv?tenant_id={tenant_id}")
    assert csv_res.status_code == 200
    assert "text/csv" in csv_res.headers["content-type"]
    # Verify spreadsheet formula injection neutralization
    assert "'=SUM(A1:A2) Evil Corp" in csv_res.text

    pdf_res = await client.get(f"/api/v1/reports/executive.pdf?tenant_id={tenant_id}")
    assert pdf_res.status_code == 200
    assert pdf_res.headers["content-type"] == "application/pdf"
    assert pdf_res.content.startswith(b"%PDF-1.4")
    assert b"xref" in pdf_res.content
    assert pdf_res.content.rstrip().endswith(b"%%EOF")
    assert b"AegisBrain MSP Executive Security Report" in pdf_res.content

    # Direct helper checks
    raw_csv = render_executive_csv(json_res.json())
    assert "overall_readiness_pct" in raw_csv
    raw_pdf = render_executive_pdf(json_res.json())
    assert raw_pdf.startswith(b"%PDF-1.4")
