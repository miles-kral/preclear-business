"""add trial requests

Revision ID: e7a3c1d9f2b6
Revises: d5f2a7c9e1b4
Create Date: 2026-12-13 10:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "e7a3c1d9f2b6"
down_revision: Union[str, Sequence[str], None] = "d5f2a7c9e1b4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    if sa.inspect(op.get_bind()).has_table("trial_requests"):
        return

    op.create_table(
        "trial_requests",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("company_name", sa.String(length=160), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("team_size", sa.String(length=30), nullable=True),
        sa.Column("message", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column(
            "evaluation_id",
            sa.Integer(),
            sa.ForeignKey("evaluation_invitations.id"),
            nullable=True,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_trial_requests_email", "trial_requests", ["email"])
    op.create_index("ix_trial_requests_created_at", "trial_requests", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_trial_requests_created_at", table_name="trial_requests")
    op.drop_index("ix_trial_requests_email", table_name="trial_requests")
    op.drop_table("trial_requests")
