"""Retain unassigned inbox records for administrator review."""
from alembic import op
import sqlalchemy as sa

revision = "0007"
down_revision = "0006"


def upgrade():
    op.add_column("inbox_items", sa.Column("hospital", sa.String(300), nullable=True))
    op.create_index("ix_inbox_items_hospital", "inbox_items", ["hospital"])


def downgrade():
    op.drop_index("ix_inbox_items_hospital", table_name="inbox_items")
    op.drop_column("inbox_items", "hospital")
