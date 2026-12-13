"""add security report email

Revision ID: f2c6e8a0b3d7
Revises: e7a3c1d9f2b6
Create Date: 2026-12-13 11:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "f2c6e8a0b3d7"
down_revision: Union[str, Sequence[str], None] = "e7a3c1d9f2b6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    columns = {
        column["name"]
        for column in sa.inspect(op.get_bind()).get_columns("organizations")
    }
    if "security_report_email" in columns:
        return

    with op.batch_alter_table("organizations") as batch_op:
        batch_op.add_column(
            sa.Column("security_report_email", sa.String(length=255), nullable=True)
        )


def downgrade() -> None:
    with op.batch_alter_table("organizations") as batch_op:
        batch_op.drop_column("security_report_email")
