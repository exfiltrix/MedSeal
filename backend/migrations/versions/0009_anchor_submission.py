"""One recoverable blockchain submission per ledger."""
from alembic import op
import sqlalchemy as sa

revision = "0009"
down_revision = "0008"


def upgrade():
    op.create_table("anchor_submissions", sa.Column("id", sa.Integer, primary_key=True),
                    sa.Column("payload", sa.Text, nullable=False))


def downgrade():
    if op.get_bind().scalar(sa.text("SELECT count(*) FROM anchor_submissions")):
        raise RuntimeError("Confirm the pending anchor before downgrading")
    op.drop_table("anchor_submissions")
