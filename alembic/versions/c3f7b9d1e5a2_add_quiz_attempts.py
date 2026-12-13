"""add lesson quiz attempts for the training record

Revision ID: c3f7b9d1e5a2
Revises: b9e4a6c8d0f1
Create Date: 2026-12-13 15:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "c3f7b9d1e5a2"
down_revision: Union[str, Sequence[str], None] = "b9e4a6c8d0f1"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    if sa.inspect(op.get_bind()).has_table("quiz_attempts"):
        return
    op.create_table(
        "quiz_attempts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("organization_id", sa.Integer(), sa.ForeignKey("organizations.id"), nullable=False),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("topic", sa.String(length=40), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column("total", sa.Integer(), nullable=False),
        sa.Column("passed", sa.Boolean(), nullable=False),
        sa.Column("quiz_token", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("quiz_token"),
    )
    op.create_index("ix_quiz_attempts_organization_id", "quiz_attempts", ["organization_id"])


def downgrade() -> None:
    op.drop_index("ix_quiz_attempts_organization_id", table_name="quiz_attempts")
    op.drop_table("quiz_attempts")
