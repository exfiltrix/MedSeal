"""Consolidate duplicate built-in seed rows, preserving jobs and frozen passport contents."""
from alembic import op
import sqlalchemy as sa

revision = "0008"
down_revision = "0007"
BUILTIN = "version = 'densenet121-res224-all'"


def upgrade():
    conn = op.get_bind()
    first = f"(SELECT MIN(id) FROM models WHERE {BUILTIN})"
    for table in ("passports", "crash_tests"):
        conn.execute(sa.text(f"UPDATE {table} SET model_id={first} WHERE model_id IN "
                             f"(SELECT id FROM models WHERE {BUILTIN} AND id <> {first})"))
    conn.execute(sa.text(f"DELETE FROM models WHERE {BUILTIN} AND id <> {first}"))
    op.create_index("uq_builtin_version", "models", ["version"], unique=True,
                    postgresql_where=sa.text(BUILTIN), sqlite_where=sa.text(BUILTIN))


def downgrade():
    op.drop_index("uq_builtin_version", table_name="models")
