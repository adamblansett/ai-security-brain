"""Knowledge graph CRUD, deterministic semantic embeddings, and snapshot digests."""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import GraphEdge, GraphNode, GraphSnapshot

NODE_KINDS = frozenset(
    {
        "identity",
        "role",
        "asset",
        "cloud_resource",
        "repo",
        "secret",
        "alert",
        "ioc",
        "vulnerability",
        "control",
        "data_store",
    }
)

EDGE_KINDS = frozenset(
    {
        "HAS_ACCESS",
        "CAN_ASSUME",
        "HOSTS",
        "EXPOSES",
        "VIOLATES_CONTROL",
        "TRIGGERED_BY",
        "CONTAINS_PII",
        "DEPENDS_ON",
    }
)

_EMBED_DIM = 64
_TOKEN_RE = re.compile(r"[a-z0-9_.:-]+")


def _format_pgvector(vec: list[float]) -> str:
    return "[" + ",".join(f"{v:.6f}" for v in vec) + "]"


def compute_embedding(text: str, dim: int = _EMBED_DIM) -> list[float]:
    """Compute a deterministic normalized hashing-trick embedding vector."""
    vec = [0.0] * dim
    tokens = _TOKEN_RE.findall(text.lower())
    if not tokens:
        return vec
    for tok in tokens:
        digest = hashlib.sha256(tok.encode("utf-8")).digest()
        idx = int.from_bytes(digest[:2], "big") % dim
        sign = 1.0 if digest[2] % 2 == 0 else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [round(v / norm, 6) for v in vec]


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


async def upsert_node(
    db: AsyncSession,
    *,
    tenant_id: str,
    external_key: str,
    node_kind: str,
    label: str,
    risk_score: float = 0.0,
    crown_jewel: bool = False,
    internet_exposed: bool = False,
    attributes: dict[str, Any] | None = None,
) -> GraphNode:
    """Create or update a tenant-scoped knowledge graph node."""
    if node_kind not in NODE_KINDS:
        raise ValueError(f"Unsupported node_kind: {node_kind}")
    attrs = attributes or {}
    embed_text = f"{node_kind} {external_key} {label} {json.dumps(attrs, sort_keys=True)}"
    embedding = compute_embedding(embed_text)

    res = await db.execute(
        select(GraphNode).where(
            GraphNode.tenant_id == tenant_id, GraphNode.external_key == external_key
        )
    )
    node = res.scalar_one_or_none()
    if node is None:
        node = GraphNode(
            tenant_id=tenant_id,
            external_key=external_key,
            node_kind=node_kind,
            label=label,
            risk_score=max(0.0, min(100.0, risk_score)),
            crown_jewel=crown_jewel,
            internet_exposed=internet_exposed,
            attributes=attrs,
            embedding=embedding,
        )
        db.add(node)
        await db.flush()
    else:
        node.node_kind = node_kind
        node.label = label
        node.risk_score = max(0.0, min(100.0, risk_score))
        node.crown_jewel = crown_jewel
        node.internet_exposed = internet_exposed
        node.attributes = attrs
        node.embedding = embedding
        await db.flush()

    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        await db.execute(
            text(
                "UPDATE graph_nodes SET embedding_vec = CAST(:vec AS vector) "
                "WHERE id = :nid AND tenant_id = :tid"
            ),
            {"vec": _format_pgvector(embedding), "nid": node.id, "tid": tenant_id},
        )
    return node


async def upsert_edge(
    db: AsyncSession,
    *,
    tenant_id: str,
    source_id: str,
    target_id: str,
    edge_kind: str,
    weight: float = 1.0,
    exploitability: float = 0.5,
    evidence: dict[str, Any] | None = None,
) -> GraphEdge:
    """Create or update a directed edge between two nodes in the same tenant."""
    if edge_kind not in EDGE_KINDS:
        raise ValueError(f"Unsupported edge_kind: {edge_kind}")

    # Enforce tenant ownership on both endpoints
    src_res = await db.execute(
        select(GraphNode.id).where(GraphNode.id == source_id, GraphNode.tenant_id == tenant_id)
    )
    tgt_res = await db.execute(
        select(GraphNode.id).where(GraphNode.id == target_id, GraphNode.tenant_id == tenant_id)
    )
    if src_res.scalar_one_or_none() is None or tgt_res.scalar_one_or_none() is None:
        raise ValueError("Both source_id and target_id must belong to the active tenant")

    ev = evidence or {}
    res = await db.execute(
        select(GraphEdge).where(
            GraphEdge.tenant_id == tenant_id,
            GraphEdge.source_id == source_id,
            GraphEdge.target_id == target_id,
            GraphEdge.edge_kind == edge_kind,
        )
    )
    edge = res.scalar_one_or_none()
    if edge is None:
        edge = GraphEdge(
            tenant_id=tenant_id,
            source_id=source_id,
            target_id=target_id,
            edge_kind=edge_kind,
            weight=max(0.05, weight),
            exploitability=max(0.0, min(1.0, exploitability)),
            evidence=ev,
        )
        db.add(edge)
        await db.flush()
    else:
        edge.weight = max(0.05, weight)
        edge.exploitability = max(0.0, min(1.0, exploitability))
        edge.evidence = ev
        await db.flush()
    return edge


async def get_tenant_graph(
    db: AsyncSession, tenant_id: str
) -> tuple[list[GraphNode], list[GraphEdge]]:
    nodes_res = await db.execute(
        select(GraphNode).where(GraphNode.tenant_id == tenant_id).order_by(GraphNode.external_key)
    )
    edges_res = await db.execute(
        select(GraphEdge).where(GraphEdge.tenant_id == tenant_id).order_by(GraphEdge.edge_kind)
    )
    return list(nodes_res.scalars().all()), list(edges_res.scalars().all())


async def capture_snapshot(db: AsyncSession, tenant_id: str) -> GraphSnapshot:
    """Compute a deterministic SHA-256 digest of the tenant's knowledge graph."""
    nodes, edges = await get_tenant_graph(db, tenant_id)
    canonical = {
        "nodes": [
            {
                "id": n.id,
                "k": n.external_key,
                "kind": n.node_kind,
                "risk": round(n.risk_score, 2),
                "cj": n.crown_jewel,
                "exp": n.internet_exposed,
            }
            for n in nodes
        ],
        "edges": [
            {
                "s": e.source_id,
                "t": e.target_id,
                "kind": e.edge_kind,
                "ex": round(e.exploitability, 3),
            }
            for e in sorted(
                edges, key=lambda item: (item.source_id, item.target_id, item.edge_kind)
            )
        ],
    }
    digest = hashlib.sha256(
        json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    snap = GraphSnapshot(
        tenant_id=tenant_id,
        sha256_digest=digest,
        node_count=len(nodes),
        edge_count=len(edges),
    )
    db.add(snap)
    await db.flush()
    return snap


async def semantic_search_nodes(
    db: AsyncSession, tenant_id: str, query: str, limit: int = 8
) -> list[dict[str, Any]]:
    """Hybrid pgvector HNSW (PostgreSQL) or in-process cosine + token-overlap search."""
    q_vec = compute_embedding(query)
    q_tokens = set(_TOKEN_RE.findall(query.lower()))

    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        rows = (
            await db.execute(
                text(
                    "SELECT id, external_key, node_kind, label, risk_score, "
                    "crown_jewel, internet_exposed, "
                    "(1.0 - (embedding_vec <=> CAST(:qvec AS vector))) AS vec_sim "
                    "FROM graph_nodes "
                    "WHERE tenant_id = :tid AND embedding_vec IS NOT NULL "
                    "ORDER BY embedding_vec <=> CAST(:qvec AS vector) ASC "
                    "LIMIT :lim"
                ),
                {"qvec": _format_pgvector(q_vec), "tid": tenant_id, "lim": max(limit * 2, 16)},
            )
        ).mappings().all()
        if rows:
            pg_scored: list[tuple[float, dict[str, Any]]] = []
            for row in rows:
                vec_score = max(0.0, float(row["vec_sim"] or 0.0))
                haystack = f"{row['node_kind']} {row['external_key']} {row['label']}".lower()
                kw_hits = sum(1 for tok in q_tokens if tok in haystack)
                kw_score = kw_hits / max(1, len(q_tokens))
                total = round(0.6 * vec_score + 0.4 * kw_score, 4)
                if total > 0.0:
                    pg_scored.append(
                        (
                            total,
                            {
                                "id": str(row["id"]),
                                "external_key": str(row["external_key"]),
                                "node_kind": str(row["node_kind"]),
                                "label": str(row["label"]),
                                "risk_score": float(row["risk_score"]),
                                "crown_jewel": bool(row["crown_jewel"]),
                                "internet_exposed": bool(row["internet_exposed"]),
                                "score": total,
                                "search_engine": "pgvector_hnsw",
                            },
                        )
                    )
            pg_scored.sort(key=lambda item: item[0], reverse=True)
            return [item[1] for item in pg_scored[:limit]]

    nodes, _ = await get_tenant_graph(db, tenant_id)
    scored: list[tuple[float, GraphNode]] = []
    for node in nodes:
        vec_score = cosine_similarity(q_vec, node.embedding)
        haystack = f"{node.node_kind} {node.external_key} {node.label}".lower()
        kw_hits = sum(1 for tok in q_tokens if tok in haystack)
        kw_score = kw_hits / max(1, len(q_tokens))
        total = round(0.6 * vec_score + 0.4 * kw_score, 4)
        if total > 0.0:
            scored.append((total, node))
    scored.sort(key=lambda item: item[0], reverse=True)
    return [
        {
            "id": node.id,
            "external_key": node.external_key,
            "node_kind": node.node_kind,
            "label": node.label,
            "risk_score": node.risk_score,
            "crown_jewel": node.crown_jewel,
            "internet_exposed": node.internet_exposed,
            "score": score,
            "search_engine": "sqlite_hybrid",
        }
        for score, node in scored[:limit]
    ]
