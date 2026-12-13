"""add organization security contact

Revision ID: d5f2a7c9e1b4
Revises: b3e8d1f4a6c2
Create Date: 2026-12-12 12:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "d5f2a7c9e1b4"
down_revision: Union[str, Sequence[str], None] = "b3e8d1f4a6c2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    columns = {
        column["name"]
        for column in sa.inspect(op.get_bind()).get_columns("organizations")
    }
    if "security_contact" in columns:
        return

    with op.batch_alter_table("organizations") as batch_op:
        batch_op.add_column(
            sa.Column("security_contact", sa.String(length=200), nullable=True)
        )


def downgrade() -> None:
    with op.batch_alter_table("organizations") as batch_op:
        batch_op.drop_column("security_contact")
