"""add weekly lessons and monthly summary emails

Revision ID: a8d3f5b7c9e2
Revises: f2c6e8a0b3d7
Create Date: 2026-12-13 12:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "a8d3f5b7c9e2"
down_revision: Union[str, Sequence[str], None] = "f2c6e8a0b3d7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _columns(table: str) -> set[str]:
    return {column["name"] for column in sa.inspect(op.get_bind()).get_columns(table)}


def upgrade() -> None:
    if "lessons_email_enabled" not in _columns("organizations"):
        with op.batch_alter_table("organizations") as batch_op:
            batch_op.add_column(
                sa.Column("lessons_email_enabled", sa.Boolean(), nullable=False, server_default=sa.true())
            )

    membership_columns = _columns("memberships")
    with op.batch_alter_table("memberships") as batch_op:
        if "lessons_email" not in membership_columns:
            batch_op.add_column(
                sa.Column("lessons_email", sa.Boolean(), nullable=False, server_default=sa.true())
            )
        if "summary_email" not in membership_columns:
            batch_op.add_column(
                sa.Column("summary_email", sa.Boolean(), nullable=False, server_default=sa.true())
            )

    if not sa.inspect(op.get_bind()).has_table("scheduled_email_log"):
        op.create_table(
            "scheduled_email_log",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("kind", sa.String(length=20), nullable=False),
            sa.Column("period", sa.String(length=20), nullable=False),
            sa.Column("membership_id", sa.Integer(), sa.ForeignKey("memberships.id"), nullable=False),
            sa.Column("organization_id", sa.Integer(), sa.ForeignKey("organizations.id"), nullable=False),
            sa.Column("detail", sa.String(length=80), nullable=True),
            sa.Column("sent_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("kind", "period", "membership_id", name="uq_scheduled_email_once"),
        )


def downgrade() -> None:
    op.drop_table("scheduled_email_log")
    with op.batch_alter_table("memberships") as batch_op:
        batch_op.drop_column("summary_email")
        batch_op.drop_column("lessons_email")
    with op.batch_alter_table("organizations") as batch_op:
        batch_op.drop_column("lessons_email_enabled")
