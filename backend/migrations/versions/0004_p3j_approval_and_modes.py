"""P3-J two-person assessment approval workflow and scope link."""

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "assessment_approvals",
        sa.Column("organisation_id", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("reference", sa.String(length=200), nullable=False),
        sa.Column("status", sa.String(length=30), nullable=False),
        sa.Column("scope_type", sa.String(length=40), nullable=False),
        sa.Column("hosts", sa.JSON(), nullable=False),
        sa.Column("approved_ips", sa.JSON(), nullable=False),
        sa.Column("ports", sa.JSON(), nullable=False),
        sa.Column("url_prefixes", sa.JSON(), nullable=False),
        sa.Column("prohibited_paths", sa.JSON(), nullable=False),
        sa.Column("allowed_methods", sa.JSON(), nullable=False),
        sa.Column("allowed_categories", sa.JSON(), nullable=False),
        sa.Column("max_requests_per_job", sa.Integer(), nullable=False),
        sa.Column("max_requests_per_day", sa.Integer(), nullable=False),
        sa.Column("min_delay_ms", sa.Integer(), nullable=False),
        sa.Column("max_depth", sa.Integer(), nullable=False),
        sa.Column("window_start", sa.String(length=5), nullable=False),
        sa.Column("window_end", sa.String(length=5), nullable=False),
        sa.Column("starts_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_addresses", sa.String(length=300), nullable=False),
        sa.Column("emergency_contact", sa.String(length=300), nullable=False),
        sa.Column("stop_conditions", sa.Text(), nullable=False),
        sa.Column("production_exploitation_excluded", sa.Boolean(), nullable=False),
        sa.Column("authenticated_testing_allowed", sa.Boolean(), nullable=False),
        sa.Column("third_parties_included", sa.Boolean(), nullable=False),
        sa.Column("checklist", sa.JSON(), nullable=False),
        sa.Column("document_hash", sa.String(length=64), nullable=False),
        sa.Column("requested_by", sa.String(length=100), nullable=False),
        sa.Column("requested_by_role", sa.String(length=40), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("approved_by", sa.String(length=100), nullable=False),
        sa.Column("approved_by_role", sa.String(length=40), nullable=False),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision_reason", sa.Text(), nullable=False),
        sa.Column("revoked_by", sa.String(length=100), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoke_reason", sa.Text(), nullable=False),
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["organisation_id"], ["organisations.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_assessment_approvals_organisation_id", "assessment_approvals", ["organisation_id"])
    op.create_index("ix_assessment_approvals_status", "assessment_approvals", ["status"])

    with op.batch_alter_table("scopes") as batch:
        batch.add_column(sa.Column("approval_id", sa.String(length=32), nullable=True))
        batch.create_index("ix_scopes_approval_id", ["approval_id"])
        batch.create_foreign_key("fk_scopes_approval_id", "assessment_approvals", ["approval_id"], ["id"])


def downgrade() -> None:
    with op.batch_alter_table("scopes") as batch:
        batch.drop_constraint("fk_scopes_approval_id", type_="foreignkey")
        batch.drop_index("ix_scopes_approval_id")
        batch.drop_column("approval_id")
    op.drop_index("ix_assessment_approvals_status", table_name="assessment_approvals")
    op.drop_index("ix_assessment_approvals_organisation_id", table_name="assessment_approvals")
    op.drop_table("assessment_approvals")
