"""Deterministic multi-domain posture drift rules evaluated against the Knowledge Graph."""

from __future__ import annotations

from typing import Any

from app.db.models import GraphEdge, GraphNode


def evaluate_graph_drift(nodes: list[GraphNode], edges: list[GraphEdge]) -> list[dict[str, Any]]:
    """Inspect graph nodes and edges for IAM, SCIM, CI/CD, TLS, and compliance drift."""
    findings: list[dict[str, Any]] = []
    node_by_id = {n.id: n for n in nodes}

    for node in nodes:
        attrs = node.attributes or {}
        if node.node_kind == "identity" and attrs.get("mfa_enabled") is False:
            findings.append(
                {
                    "domain": "saas_scim",
                    "rule_id": "BRAIN-SCIM-001",
                    "severity": "critical" if attrs.get("privileged") else "high",
                    "title": f"Identity missing MFA: {node.label}",
                    "resource_key": node.external_key,
                    "control_codes": ["SOC2:CC6.1", "HIPAA:164.312(d)", "NIST:PR.AA-03"],
                    "diff_payload": {"field": "mfa_enabled", "current": False, "expected": True},
                }
            )
        if node.node_kind == "identity" and attrs.get("stale_credential") is True:
            findings.append(
                {
                    "domain": "saas_scim",
                    "rule_id": "BRAIN-SCIM-002",
                    "severity": "high",
                    "title": f"Stale/orphaned credential detected: {node.label}",
                    "resource_key": node.external_key,
                    "control_codes": ["SOC2:CC6.2", "NIST:PR.AA-05"],
                    "diff_payload": {"field": "active", "current": True, "expected": False},
                }
            )
        if (
            node.node_kind in {"cloud_resource", "data_store"}
            and attrs.get("public_access") is True
        ):
            findings.append(
                {
                    "domain": "cloud_iam",
                    "rule_id": "BRAIN-IAM-001",
                    "severity": "critical",
                    "title": f"Publicly accessible cloud resource: {node.label}",
                    "resource_key": node.external_key,
                    "control_codes": ["SOC2:CC6.6", "HIPAA:164.312(a)(1)", "GDPR:Art.32"],
                    "diff_payload": {
                        "field": "public_access_block",
                        "current": False,
                        "expected": True,
                    },
                }
            )
        if node.node_kind == "secret" and attrs.get("in_repo") is True:
            findings.append(
                {
                    "domain": "github_ci",
                    "rule_id": "BRAIN-CI-001",
                    "severity": "critical",
                    "title": f"Secret committed in repository: {node.label}",
                    "resource_key": node.external_key,
                    "control_codes": ["SOC2:CC6.7", "NIST:PR.DS-02"],
                    "diff_payload": {
                        "field": "secret_storage",
                        "current": "git",
                        "expected": "vault",
                    },
                }
            )
        if node.node_kind == "asset" and attrs.get("tls_days_remaining", 90) < 14:
            findings.append(
                {
                    "domain": "compliance",
                    "rule_id": "BRAIN-TLS-001",
                    "severity": "medium",
                    "title": f"TLS certificate expiring soon: {node.label}",
                    "resource_key": node.external_key,
                    "control_codes": ["SOC2:CC6.7", "NIST:PR.DS-02"],
                    "diff_payload": {
                        "field": "tls_days_remaining",
                        "current": attrs.get("tls_days_remaining"),
                        "expected": ">= 30",
                    },
                }
            )

    for edge in edges:
        if edge.edge_kind == "CAN_ASSUME" and edge.exploitability >= 0.8:
            src = node_by_id.get(edge.source_id)
            tgt = node_by_id.get(edge.target_id)
            if src and tgt:
                findings.append(
                    {
                        "domain": "cloud_iam",
                        "rule_id": "BRAIN-IAM-002",
                        "severity": "high",
                        "title": f"High-exploitability role assumption: {src.label} -> {tgt.label}",
                        "resource_key": f"{src.external_key}->{tgt.external_key}",
                        "control_codes": ["SOC2:CC6.3", "NIST:PR.AA-05"],
                        "diff_payload": {
                            "edge_kind": edge.edge_kind,
                            "exploitability": edge.exploitability,
                            "recommended": "Restrict trust policy & require MFA condition",
                        },
                    }
                )

    return findings
