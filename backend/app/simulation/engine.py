"""Deterministic weighted Dijkstra attack-path and choke-point solver."""

from __future__ import annotations

import heapq
from collections import Counter, defaultdict
from typing import Any

from app.db.models import GraphEdge, GraphNode

_TRAVERSABLE_EDGES = frozenset(
    {
        "HAS_ACCESS",
        "CAN_ASSUME",
        "HOSTS",
        "EXPOSES",
        "TRIGGERED_BY",
        "DEPENDS_ON",
    }
)


def _edge_traversal_cost(edge: GraphEdge, target: GraphNode) -> float:
    """Lower cost = easier for an attacker to traverse."""
    base = max(0.15, 1.25 - edge.exploitability)
    attrs = target.attributes or {}
    if attrs.get("mfa_enabled") is False:
        base *= 0.65
    if attrs.get("stale_credential") is True:
        base *= 0.7
    if target.internet_exposed:
        base *= 0.75
    return max(0.08, round(base * edge.weight, 4))


def simulate_attack_paths(
    nodes: list[GraphNode],
    edges: list[GraphEdge],
    *,
    entry_node_id: str | None = None,
    max_hops: int = 6,
    limit: int = 10,
) -> dict[str, Any]:
    """Compute ranked multi-hop paths from exposed/alert entries to crown jewels."""
    node_by_id: dict[str, GraphNode] = {n.id: n for n in nodes}
    adj: dict[str, list[GraphEdge]] = defaultdict(list)
    for edge in edges:
        if edge.edge_kind in _TRAVERSABLE_EDGES and edge.source_id in node_by_id:
            adj[edge.source_id].append(edge)

    if entry_node_id:
        entries = [node_by_id[entry_node_id]] if entry_node_id in node_by_id else []
    else:
        entries = [n for n in nodes if n.internet_exposed or n.node_kind in {"alert", "ioc"}]
    crown_jewel_ids = {n.id for n in nodes if n.crown_jewel}

    paths: list[dict[str, Any]] = []
    choke_edge_counter: Counter[str] = Counter()
    choke_node_counter: Counter[str] = Counter()
    edge_by_id: dict[str, GraphEdge] = {e.id: e for e in edges}

    for entry in entries:
        # Dijkstra over (cost, hops, node_id, edge_ids, node_ids)
        heap: list[tuple[float, int, str, tuple[str, ...], tuple[str, ...]]] = [
            (0.0, 0, entry.id, (), (entry.id,))
        ]
        best_target_cost: dict[str, float] = {}
        visited_best: dict[tuple[str, int], float] = {(entry.id, 0): 0.0}

        while heap:
            cost, hops, curr_id, e_ids, n_ids = heapq.heappop(heap)
            if curr_id in crown_jewel_ids and hops > 0:
                if curr_id in best_target_cost and cost >= best_target_cost[curr_id]:
                    continue
                best_target_cost[curr_id] = cost
                composite = round(max(10.0, min(99.5, 100.0 - cost * 18.0 + len(e_ids) * 2.0)), 1)
                hop_chain = [
                    {
                        "edge_id": eid,
                        "edge_kind": edge_by_id[eid].edge_kind,
                        "source_id": edge_by_id[eid].source_id,
                        "source_label": node_by_id[edge_by_id[eid].source_id].label,
                        "target_id": edge_by_id[eid].target_id,
                        "target_label": node_by_id[edge_by_id[eid].target_id].label,
                        "exploitability": edge_by_id[eid].exploitability,
                    }
                    for eid in e_ids
                ]
                paths.append(
                    {
                        "entry_node_id": entry.id,
                        "entry_label": entry.label,
                        "target_node_id": curr_id,
                        "target_label": node_by_id[curr_id].label,
                        "hop_count": hops,
                        "traversal_cost": round(cost, 3),
                        "composite_score": composite,
                        "hop_chain": hop_chain,
                    }
                )
                for eid in e_ids:
                    choke_edge_counter[eid] += 1
                for nid in n_ids[1:-1]:
                    choke_node_counter[nid] += 1
                continue

            if hops >= max_hops:
                continue

            for edge in adj.get(curr_id, []):
                if edge.target_id in n_ids:
                    continue
                target_node = node_by_id.get(edge.target_id)
                if target_node is None:
                    continue
                next_cost = cost + _edge_traversal_cost(edge, target_node)
                state = (edge.target_id, hops + 1)
                if state not in visited_best or next_cost < visited_best[state]:
                    visited_best[state] = next_cost
                    heapq.heappush(
                        heap,
                        (
                            next_cost,
                            hops + 1,
                            edge.target_id,
                            (*e_ids, edge.id),
                            (*n_ids, edge.target_id),
                        ),
                    )

    paths.sort(key=lambda p: p["composite_score"], reverse=True)
    top_paths = paths[:limit]

    choke_points: list[dict[str, Any]] = []
    total_paths = max(1, len(paths))
    for eid, count in choke_edge_counter.most_common(5):
        edge = edge_by_id[eid]
        choke_points.append(
            {
                "kind": "edge",
                "id": eid,
                "label": (
                    f"{node_by_id[edge.source_id].label} "
                    f"-[{edge.edge_kind}]-> {node_by_id[edge.target_id].label}"
                ),
                "paths_disrupted": count,
                "blast_radius_reduction_pct": round((count / total_paths) * 100.0, 1),
            }
        )
    for nid, count in choke_node_counter.most_common(3):
        choke_points.append(
            {
                "kind": "node",
                "id": nid,
                "label": node_by_id[nid].label,
                "paths_disrupted": count,
                "blast_radius_reduction_pct": round((count / total_paths) * 100.0, 1),
            }
        )
    choke_points.sort(key=lambda c: c["paths_disrupted"], reverse=True)

    return {
        "paths_found": len(paths),
        "attack_paths": top_paths,
        "choke_points": choke_points,
        "max_score": top_paths[0]["composite_score"] if top_paths else 0.0,
    }
