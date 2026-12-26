"""Real PostgreSQL 16 + pgvector HNSW & FORCE ROW LEVEL SECURITY integration tests.

Runs automatically in CI when POSTGRES_TEST_URL is provided; skipped cleanly on SQLite-only runs.
"""

from __future__ import annotations

import os

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.models import AuditEvent, GraphNode, Tenant
from app.db.session import set_rls_tenant_context
from app.governance.service import append_audit_event, verify_audit_chain
from app.graph.service import semantic_search_nodes, upsert_node

POSTGRES_TEST_URL = os.environ.get("POSTGRES_TEST_URL", "").strip()
POSTGRES_APP_URL = os.environ.get("POSTGRES_APP_URL", "").strip()


@pytest.mark.skipif(not POSTGRES_TEST_URL, reason="POSTGRES_TEST_URL not configured")
async def test_postgres_force_rls_isolation_and_pgvector_hnsw() -> None:
    """Verify non-superuser FORCE RLS tenant isolation, audit chains, and pgvector HNSW search."""
    admin_engine = create_async_engine(POSTGRES_TEST_URL, future=True)
    admin_factory = async_sessionmaker(admin_engine, expire_on_commit=False)

    async with admin_factory() as admin_db:
        # Ensure clean tenants for deterministic run
        t_a = Tenant(
            slug="pg-rls-alpha",
            name="Alpha Healthcare VPC",
            edition="enterprise_vpc",
            llm_egress_policy="zero_egress",
        )
        t_b = Tenant(
            slug="pg-rls-beta",
            name="Beta FinTech Client",
            edition="msp_vciso",
            llm_egress_policy="zero_egress",
        )
        admin_db.add_all([t_a, t_b])
        await admin_db.flush()

        await set_rls_tenant_context(admin_db, t_a.id)
        await upsert_node(
            admin_db,
            tenant_id=t_a.id,
            external_key="alpha:data:ehr-phi-vault",
            node_kind="data_store",
            label="Alpha EHR Patient PHI Vault",
            risk_score=96.0,
            crown_jewel=True,
        )
        await set_rls_tenant_context(admin_db, t_b.id)
        await upsert_node(
            admin_db,
            tenant_id=t_b.id,
            external_key="beta:data:wire-settlement-db",
            node_kind="data_store",
            label="Beta Wire Settlement DB",
            risk_score=94.0,
            crown_jewel=True,
        )
        await admin_db.commit()
        tid_a, tid_b = t_a.id, t_b.id

    await admin_engine.dispose()

    # Connect as non-superuser role to enforce PostgreSQL FORCE ROW LEVEL SECURITY
    app_url = POSTGRES_APP_URL or POSTGRES_TEST_URL
    app_engine = create_async_engine(app_url, future=True)
    app_factory = async_sessionmaker(app_engine, expire_on_commit=False)

    async with app_factory() as db:
        assert isinstance(db, AsyncSession)
        # 1. With tenant A context, SELECT without WHERE MUST only see Tenant A's node
        await set_rls_tenant_context(db, tid_a)
        visible_a = (await db.execute(select(GraphNode))).scalars().all()
        assert len(visible_a) == 1
        assert visible_a[0].tenant_id == tid_a

        # 2. Native pgvector HNSW semantic search returns Tenant A result with engine=pgvector_hnsw
        hits = await semantic_search_nodes(db, tid_a, "patient phi vault", limit=5)
        assert len(hits) == 1
        assert hits[0]["external_key"] == "alpha:data:ehr-phi-vault"
        assert hits[0]["search_engine"] == "pgvector_hnsw"

        # 3. Per-tenant SHA-256 audit chains append & verify independently under FORCE RLS
        await append_audit_event(
            db, tenant_id=tid_a, event_type="rls.test.1", actor_id="alpha-op", payload={"step": 1}
        )
        await append_audit_event(
            db, tenant_id=tid_a, event_type="rls.test.2", actor_id="alpha-op", payload={"step": 2}
        )
        await db.commit()

        await set_rls_tenant_context(db, tid_b)
        await append_audit_event(
            db, tenant_id=tid_b, event_type="rls.test.1", actor_id="beta-op", payload={"step": 1}
        )
        await db.commit()

        await set_rls_tenant_context(db, tid_a)
        audit_a = await verify_audit_chain(db, tenant_id=tid_a)
        assert audit_a["valid"] is True
        assert audit_a["checked_count"] == 2
        visible_audit_a = (await db.execute(select(AuditEvent))).scalars().all()
        assert all(ev.tenant_id == tid_a for ev in visible_audit_a)

        await set_rls_tenant_context(db, tid_b)
        audit_b = await verify_audit_chain(db, tenant_id=tid_b)
        assert audit_b["valid"] is True
        assert audit_b["checked_count"] == 1

        # 4. Cross-tenant INSERT under Tenant A RLS context MUST fail WITH CHECK violation
        await set_rls_tenant_context(db, tid_a)
        with pytest.raises(DBAPIError):
            await db.execute(
                text(
                    "INSERT INTO graph_nodes (id, tenant_id, external_key, node_kind, label, "
                    "risk_score, crown_jewel, internet_exposed, attributes, embedding) "
                    "VALUES ('00000000-0000-0000-0000-000000000999', :bad_tid, 'evil:node', "
                    "'asset', 'Cross-Tenant Injection', 99.0, false, true, '{}'::json, '[]'::json)"
                ),
                {"bad_tid": tid_b},
            )
        await db.rollback()

    await app_engine.dispose()
