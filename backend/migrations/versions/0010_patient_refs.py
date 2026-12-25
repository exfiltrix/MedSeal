"""Bind the patient's name and birth date (keyed hashes) to a seal, sig_version 3."""
from alembic import op
import sqlalchemy as sa

revision = "0010"
down_revision = "0009"


def upgrade():
    op.add_column("seals", sa.Column("patient_refs", sa.Text, nullable=False, server_default="{}"))


def downgrade():
    if op.get_bind().scalar(sa.text("SELECT count(*) FROM seals WHERE sig_version >= 3")):
        raise RuntimeError("Seals signed with sig_version 3 need this column to verify")
    op.drop_column("seals", "patient_refs")
