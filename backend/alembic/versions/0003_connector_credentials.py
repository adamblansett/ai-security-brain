"""Add connector_credentials table with PostgreSQL FORCE ROW LEVEL SECURITY.

Revision ID: 0003_connector_credentials
Revises: 0002_postgres_rls
Create Date: 2026-12-26
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0003_connector_credentials"
down_revision: str | None = "0002_postgres_rls"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "connector_credentials",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.String(length=36),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("connector_name", sa.String(length=64), nullable=False),
        sa.Column("endpoint_url", sa.String(length=300), nullable=True),
        sa.Column("encrypted_token", sa.Text(), nullable=False),
        sa.Column("token_fingerprint", sa.String(length=16), nullable=False),
        sa.Column("updated_by", sa.String(length=120), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("tenant_id", "connector_name", name="uq_connector_cred_tenant_name"),
    )
    op.create_index("ix_connector_credentials_tenant_id", "connector_credentials", ["tenant_id"])

    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute('ALTER TABLE "connector_credentials" ENABLE ROW LEVEL SECURITY')
        op.execute('ALTER TABLE "connector_credentials" FORCE ROW LEVEL SECURITY')
        op.execute(
            'CREATE POLICY tenant_isolation_policy ON "connector_credentials" '
            "USING (tenant_id = current_setting('app.current_tenant_id', true)) "
            "WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true))"
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute('DROP POLICY IF EXISTS tenant_isolation_policy ON "connector_credentials"')
        op.execute('ALTER TABLE "connector_credentials" NO FORCE ROW LEVEL SECURITY')
        op.execute('ALTER TABLE "connector_credentials" DISABLE ROW LEVEL SECURITY')
    op.drop_index("ix_connector_credentials_tenant_id", table_name="connector_credentials")
    op.drop_table("connector_credentials")
