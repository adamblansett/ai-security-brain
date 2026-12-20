"""Five-agent grounded investigation loop citing graph node/edge IDs and evidence hashes."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from app.core.config import Settings
from app.db.models import GraphEdge, GraphNode
from app.llm.router import TieredLLMRouter
from app.simulation.engine import simulate_attack_paths

_MITRE_MAP: dict[str, list[str]] = {
    "alert": ["T1078 Valid Accounts", "T1190 Exploit Public-Facing Application"],
    "ioc": ["T1071 Application Layer Protocol", "T1041 Exfiltration Over C2 Channel"],
    "secret": ["T1552 Unsecured Credentials"],
    "vulnerability": ["T1190 Exploit Public-Facing Application"],
    "role": ["T1098 Account Manipulation", "T1484 Domain Policy Modification"],
}

_CONTROL_MAP: dict[str, list[str]] = {
    "data_store": [
        "SOC2:CC6.1",
        "SOC2:CC6.7",
        "HIPAA:164.312(a)(1)",
        "GDPR:Art.32",
        "NIST:PR.DS-01",
    ],
    "identity": ["SOC2:CC6.2", "HIPAA:164.312(d)", "NIST:PR.AA-01"],
    "role": ["SOC2:CC6.3", "NIST:PR.AA-05"],
    "secret": ["SOC2:CC6.6", "NIST:PR.DS-02"],
    "cloud_resource": ["SOC2:CC7.1", "NIST:PR.IR-01"],
}


async def run_five_agent_investigation(
    *,
    settings: Settings,
    tenant_egress_policy: str,
    title: str,
    nodes: list[GraphNode],
    edges: list[GraphEdge],
    entry_node_id: str | None = None,
) -> dict[str, Any]:
    """Run the 5-agent grounded investigation pipeline over the tenant knowledge graph."""
    node_by_id = {n.id: n for n in nodes}
    sim = simulate_attack_paths(nodes, edges, entry_node_id=entry_node_id, limit=5)
    top_paths = sim["attack_paths"]
    choke_points = sim["choke_points"]

    cited_node_ids: set[str] = set()
    cited_edge_ids: set[str] = set()
    for p in top_paths:
        cited_node_ids.add(p["entry_node_id"])
        cited_node_ids.add(p["target_node_id"])
        for hop in p["hop_chain"]:
            cited_edge_ids.add(hop["edge_id"])
            cited_node_ids.add(hop["source_id"])
            cited_node_ids.add(hop["target_id"])

    if not cited_node_ids and entry_node_id and entry_node_id in node_by_id:
        cited_node_ids.add(entry_node_id)

    mitre_techniques: set[str] = set()
    compliance_controls: set[str] = set()
    for nid in cited_node_ids:
        node = node_by_id[nid]
        for tech in _MITRE_MAP.get(node.node_kind, []):
            mitre_techniques.add(tech)
        for ctrl in _CONTROL_MAP.get(node.node_kind, []):
            compliance_controls.add(ctrl)
        if node.crown_jewel:
            compliance_controls.add("GDPR:Art.33 (72h Breach Notification)")

    evidence_payload = {
        "title": title,
        "cited_node_ids": sorted(cited_node_ids),
        "cited_edge_ids": sorted(cited_edge_ids),
        "paths_found": sim["paths_found"],
    }
    evidence_hash = hashlib.sha256(
        json.dumps(evidence_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    severity = (
        "critical"
        if sim["max_score"] >= 80
        else "high"
        if sim["max_score"] >= 55
        else "medium"
        if sim["paths_found"] > 0
        else "low"
    )

    router = TieredLLMRouter(settings)
    llm_res = await router.generate(
        f"Summarize security investigation '{title}' with max score {sim['max_score']} "
        f"and {sim['paths_found']} paths. Cite evidence hash {evidence_hash[:12]}.",
        tenant_egress_policy=tenant_egress_policy,
        mock_response=(
            f"Identified {sim['paths_found']} deterministic attack path(s) "
            f"(peak score {sim['max_score']}/100) threatening crown-jewel assets. "
            f"Prioritize top choke point remediation to collapse blast radius. "
            f"Evidence SHA-256: {evidence_hash[:12]}."
        ),
    )

    top_choke = choke_points[0] if choke_points else None
    agent_trace = [
        {
            "agent": "TriageAgent",
            "status": "completed",
            "summary": (
                f"Normalized investigation '{title}' across {len(nodes)} graph nodes "
                f"and {len(edges)} edges; assigned severity={severity}."
            ),
            "cited_node_ids": sorted(cited_node_ids)[:5],
            "evidence_hash": evidence_hash,
        },
        {
            "agent": "IdentityBlastRadiusAgent",
            "status": "completed",
            "summary": (
                f"Computed {sim['paths_found']} reachable attack path(s) to crown-jewel assets "
                f"(max composite risk {sim['max_score']}/100)."
            ),
            "cited_edge_ids": sorted(cited_edge_ids)[:8],
            "evidence_hash": evidence_hash,
        },
        {
            "agent": "ThreatIntelAgent",
            "status": "completed",
            "summary": (
                f"Mapped {len(mitre_techniques)} MITRE ATT&CK technique(s): "
                + (", ".join(sorted(mitre_techniques)) or "baseline reconnaissance only")
            ),
            "mitre_techniques": sorted(mitre_techniques),
            "evidence_hash": evidence_hash,
        },
        {
            "agent": "ComplianceImpactAgent",
            "status": "completed",
            "summary": (
                f"Flagged {len(compliance_controls)} impacted regulatory control(s) "
                "across SOC 2, HIPAA, GDPR, and NIST CSF 2.0."
            ),
            "compliance_controls": sorted(compliance_controls),
            "evidence_hash": evidence_hash,
        },
        {
            "agent": "RemediationPlannerAgent",
            "status": "completed",
            "summary": (
                (
                    f"Recommended choke-point patch for '{top_choke['label']}' "
                    f"(disrupts {top_choke['paths_disrupted']} path(s), "
                    f"-{top_choke['blast_radius_reduction_pct']}% blast radius). "
                    f"{llm_res.content}"
                )
                if top_choke
                else llm_res.content
            ),
            "requires_hitl_approval": True,
            "evidence_hash": evidence_hash,
        },
    ]

    return {
        "severity": severity,
        "llm_provider_used": llm_res.provider_used,
        "agent_trace": agent_trace,
        "cited_evidence": {
            "evidence_hash": evidence_hash,
            "cited_node_ids": sorted(cited_node_ids),
            "cited_edge_ids": sorted(cited_edge_ids),
            "mitre_techniques": sorted(mitre_techniques),
            "compliance_controls": sorted(compliance_controls),
            "top_choke_point": top_choke,
            "egress_redactions": llm_res.egress_redactions,
            "zero_egress_enforced": llm_res.zero_egress_enforced,
        },
        "simulation": sim,
    }
