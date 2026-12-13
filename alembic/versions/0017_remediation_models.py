"""Remediation plans, human-approval gates, and sandbox verification."""
from alembic import op
import sqlalchemy as sa

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None


def _is_postgres() -> bool:
    return op.get_bind().dialect.name == "postgresql"


def upgrade() -> None:
    op.create_table(
        "remediation_plans",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("scan_id", sa.String(), sa.ForeignKey("scans.id"), nullable=False),
        sa.Column("finding_id", sa.String(), sa.ForeignKey("findings.id"), nullable=True),
        sa.Column("fingerprint", sa.String(), nullable=False),
        sa.Column("owner_token", sa.String(), nullable=True),
        sa.Column("owner_user_id", sa.String(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("org_id", sa.String(), sa.ForeignKey("organizations.id"), nullable=True),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("file_path", sa.String(), nullable=False),
        sa.Column("line_number", sa.Integer(), nullable=True),
        sa.Column("rule_id", sa.String(), nullable=True),
        sa.Column("masked_evidence", sa.Text(), nullable=True),
        sa.Column("analysis_provenance", sa.String(), nullable=False),
        sa.Column("plan_summary", sa.Text(), nullable=False),
        sa.Column("expected_improvement", sa.Text(), nullable=False),
        sa.Column("proposed_patch", sa.Text(), nullable=False),
        sa.Column("target_origin", sa.String(), nullable=True),
        sa.Column("approved_by", sa.String(), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("execution_backend", sa.String(), nullable=True),
        sa.Column("sandbox_id", sa.String(), nullable=True),
        sa.Column("execution_logs", sa.Text(), nullable=True),
        sa.Column("test_results", sa.Text(), nullable=True),
        sa.Column("verification_summary", sa.Text(), nullable=True),
        sa.Column("before_fingerprints", sa.Text(), nullable=True),
        sa.Column("after_fingerprints", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_remediation_plans_scan_id", "remediation_plans", ["scan_id"])
    op.create_index("ix_remediation_plans_finding_id", "remediation_plans", ["finding_id"])
    op.create_index("ix_remediation_plans_fingerprint", "remediation_plans", ["fingerprint"])
    op.create_index("ix_remediation_plans_owner_token", "remediation_plans", ["owner_token"])
    op.create_index("ix_remediation_plans_owner_user_id", "remediation_plans", ["owner_user_id"])
    op.create_index("ix_remediation_plans_org_id", "remediation_plans", ["org_id"])
    op.create_index("ix_remediation_plans_status", "remediation_plans", ["status"])

    if _is_postgres():
        op.execute("ALTER TABLE remediation_plans ENABLE ROW LEVEL SECURITY")


def downgrade() -> None:
    op.drop_index("ix_remediation_plans_status", table_name="remediation_plans")
    op.drop_index("ix_remediation_plans_org_id", table_name="remediation_plans")
    op.drop_index("ix_remediation_plans_owner_user_id", table_name="remediation_plans")
    op.drop_index("ix_remediation_plans_owner_token", table_name="remediation_plans")
    op.drop_index("ix_remediation_plans_fingerprint", table_name="remediation_plans")
    op.drop_index("ix_remediation_plans_finding_id", table_name="remediation_plans")
    op.drop_index("ix_remediation_plans_scan_id", table_name="remediation_plans")
    op.drop_table("remediation_plans")
