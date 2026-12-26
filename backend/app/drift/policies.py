"""Custom Policy-as-Code drift rule evaluation against Knowledge Graph nodes and edges."""

from __future__ import annotations

from typing import Any

from app.db.models import DriftPolicy, GraphEdge, GraphNode

_VALID_TARGET_TYPES = frozenset({"node", "edge"})
_VALID_SEVERITIES = frozenset({"low", "medium", "high", "critical"})


def validate_policy_spec(
    *,
    target_type: str,
    severity: str,
    match_kind: str,
    condition: dict[str, Any],
) -> None:
    """Validate declarative custom policy definition before persisting."""
    if target_type not in _VALID_TARGET_TYPES:
        raise ValueError(f"Unsupported target_type '{target_type}'. Expected 'node' or 'edge'.")
    if severity not in _VALID_SEVERITIES:
        raise ValueError(
            f"Unsupported severity '{severity}'. Expected: {sorted(_VALID_SEVERITIES)}"
        )
    if not match_kind.strip():
        raise ValueError("match_kind must be non-empty.")
    if not isinstance(condition, dict) or not condition:
        raise ValueError("condition must be a non-empty JSON object.")


def _node_matches(node: GraphNode, condition: dict[str, Any]) -> bool:
    attrs = node.attributes or {}
    if "min_risk_score" in condition and node.risk_score < float(condition["min_risk_score"]):
        return False
    if "internet_exposed" in condition and node.internet_exposed is not bool(
        condition["internet_exposed"]
    ):
        return False
    if "crown_jewel" in condition and node.crown_jewel is not bool(condition["crown_jewel"]):
        return False

    eq_map = condition.get("attribute_equals")
    if isinstance(eq_map, dict):
        for key, expected in eq_map.items():
            if attrs.get(key) != expected:
                return False

    lt_map = condition.get("attribute_lt")
    if isinstance(lt_map, dict):
        for key, threshold in lt_map.items():
            raw = attrs.get(key)
            if raw is None or float(raw) >= float(threshold):
                return False

    gt_map = condition.get("attribute_gt")
    if isinstance(gt_map, dict):
        for key, threshold in gt_map.items():
            raw = attrs.get(key)
            if raw is None or float(raw) <= float(threshold):
                return False

    return True


def evaluate_custom_policies(
    nodes: list[GraphNode],
    edges: list[GraphEdge],
    policies: list[DriftPolicy],
) -> list[dict[str, Any]]:
    """Evaluate enabled tenant-defined Policy-as-Code rules against the graph."""
    findings: list[dict[str, Any]] = []
    node_by_id = {n.id: n for n in nodes}

    for pol in policies:
        if not pol.enabled:
            continue
        cond = pol.condition or {}
        if pol.target_type == "node":
            for node in nodes:
                if node.node_kind != pol.match_kind and pol.match_kind != "*":
                    continue
                if _node_matches(node, cond):
                    findings.append(
                        {
                            "domain": pol.domain,
                            "rule_id": pol.rule_id,
                            "severity": pol.severity,
                            "title": f"{pol.title}: {node.label}",
                            "resource_key": node.external_key,
                            "control_codes": list(pol.control_codes or []),
                            "diff_payload": {
                                "policy_id": pol.id,
                                "custom_policy": True,
                                "condition": cond,
                            },
                        }
                    )
        elif pol.target_type == "edge":
            min_exp = float(cond.get("min_exploitability", 0.0))
            for edge in edges:
                if edge.edge_kind != pol.match_kind and pol.match_kind != "*":
                    continue
                if edge.exploitability < min_exp:
                    continue
                src = node_by_id.get(edge.source_id)
                tgt = node_by_id.get(edge.target_id)
                if src and tgt:
                    findings.append(
                        {
                            "domain": pol.domain,
                            "rule_id": pol.rule_id,
                            "severity": pol.severity,
                            "title": f"{pol.title}: {src.label} -> {tgt.label}",
                            "resource_key": f"{src.external_key}->{tgt.external_key}",
                            "control_codes": list(pol.control_codes or []),
                            "diff_payload": {
                                "policy_id": pol.id,
                                "custom_policy": True,
                                "edge_kind": edge.edge_kind,
                                "exploitability": edge.exploitability,
                            },
                        }
                    )
    return findings
