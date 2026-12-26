"""Add pgvector HNSW index on graph_nodes plus drift_policies and alert_channels tables with RLS.

Revision ID: 0004_pgvector_policies_alerts
Revises: 0003_connector_credentials
Create Date: 2026-12-26
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0004_pgvector_policies_alerts"
down_revision: str | None = "0003_connector_credentials"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "drift_policies",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.String(length=36),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("rule_id", sa.String(length=48), nullable=False),
        sa.Column("domain", sa.String(length=40), nullable=False, server_default="custom_policy"),
        sa.Column("severity", sa.String(length=24), nullable=False, server_default="high"),
        sa.Column("title", sa.String(length=240), nullable=False),
        sa.Column("target_type", sa.String(length=16), nullable=False, server_default="node"),
        sa.Column("match_kind", sa.String(length=40), nullable=False),
        sa.Column("condition", sa.JSON(), nullable=False),
        sa.Column("control_codes", sa.JSON(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_by", sa.String(length=120), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("tenant_id", "rule_id", name="uq_drift_policy_tenant_rule"),
    )
    op.create_index("ix_drift_policies_tenant_id", "drift_policies", ["tenant_id"])

    op.create_table(
        "alert_channels",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.String(length=36),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=80), nullable=False),
        sa.Column("channel_type", sa.String(length=32), nullable=False),
        sa.Column("webhook_url", sa.String(length=400), nullable=False),
        sa.Column("encrypted_secret", sa.Text(), nullable=True),
        sa.Column("min_severity", sa.String(length=24), nullable=False, server_default="high"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_by", sa.String(length=120), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("tenant_id", "name", name="uq_alert_channel_tenant_name"),
    )
    op.create_index("ix_alert_channels_tenant_id", "alert_channels", ["tenant_id"])

    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("CREATE EXTENSION IF NOT EXISTS vector")
        op.execute("ALTER TABLE graph_nodes ADD COLUMN IF NOT EXISTS embedding_vec vector(64)")
        op.execute(
            "CREATE INDEX IF NOT EXISTS ix_graph_nodes_embedding_hnsw "
            "ON graph_nodes USING hnsw (embedding_vec vector_cosine_ops)"
        )
        for table in ("drift_policies", "alert_channels"):
            op.execute(f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY')
            op.execute(f'ALTER TABLE "{table}" FORCE ROW LEVEL SECURITY')
            op.execute(f'DROP POLICY IF EXISTS tenant_isolation_policy ON "{table}"')
            op.execute(
                f'CREATE POLICY tenant_isolation_policy ON "{table}" '
                "USING (tenant_id = current_setting('app.current_tenant_id', true)) "
                "WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true))"
            )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in ("alert_channels", "drift_policies"):
            op.execute(f'DROP POLICY IF EXISTS tenant_isolation_policy ON "{table}"')
            op.execute(f'ALTER TABLE "{table}" NO FORCE ROW LEVEL SECURITY')
            op.execute(f'ALTER TABLE "{table}" DISABLE ROW LEVEL SECURITY')
        op.execute("DROP INDEX IF EXISTS ix_graph_nodes_embedding_hnsw")
        op.execute("ALTER TABLE graph_nodes DROP COLUMN IF EXISTS embedding_vec")
    op.drop_index("ix_alert_channels_tenant_id", table_name="alert_channels")
    op.drop_table("alert_channels")
    op.drop_index("ix_drift_policies_tenant_id", table_name="drift_policies")
    op.drop_table("drift_policies")
