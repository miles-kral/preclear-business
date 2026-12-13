"""add the forwarding address for checking emails

Revision ID: b9e4a6c8d0f1
Revises: a8d3f5b7c9e2
Create Date: 2026-12-13 13:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "b9e4a6c8d0f1"
down_revision: Union[str, Sequence[str], None] = "a8d3f5b7c9e2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    columns = {column["name"] for column in sa.inspect(bind).get_columns("organizations")}
    if "forward_environment_id" not in columns:
        with op.batch_alter_table("organizations") as batch_op:
            batch_op.add_column(sa.Column("forward_environment_id", sa.Integer(), nullable=True))

    if not sa.inspect(bind).has_table("inbound_emails"):
        op.create_table(
            "inbound_emails",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("provider_id", sa.String(length=100), nullable=False),
            sa.Column("status", sa.String(length=20), nullable=False),
            sa.Column("reason", sa.String(length=80), nullable=True),
            sa.Column("organization_id", sa.Integer(), sa.ForeignKey("organizations.id"), nullable=True),
            sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
            sa.Column("checks", sa.Integer(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("provider_id"),
        )
        op.create_index("ix_inbound_emails_created_at", "inbound_emails", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_inbound_emails_created_at", table_name="inbound_emails")
    op.drop_table("inbound_emails")
    with op.batch_alter_table("organizations") as batch_op:
        batch_op.drop_column("forward_environment_id")
