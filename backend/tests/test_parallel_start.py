"""Exercise five independent API startups against the disposable PostgreSQL test schema."""
import os
import subprocess
import sys

import pytest
from sqlalchemy import create_engine, text

from tests.conftest import TEST_DB_URL, fresh_database


@pytest.mark.skipif(not TEST_DB_URL.startswith("postgresql"), reason="requires disposable PostgreSQL")
def test_parallel_start(tmp_path):
    # Pipe barrier after imports to make the first schema inspection race reproducible.
    code = """from app.main import prepare
import sys
print('ready', flush=True)
sys.stdin.readline()
prepare()
"""
    env = dict(os.environ, MEDSEAL_DB_URL=TEST_DB_URL, MEDSEAL_STORAGE_DIR=str(tmp_path),
               MEDSEAL_KEYS_DIR=str(tmp_path), MEDSEAL_ANCHOR_PATH=str(tmp_path / "anchors.jsonl"))
    failures = []
    for attempt in range(3):
        url = fresh_database(tmp_path)
        with (tmp_path / f"start-{attempt}.log").open("w") as log:
            workers = [subprocess.Popen([sys.executable, "-c", code], env=env, stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=log, text=True) for _ in range(5)]
            try:
                assert all(p.stdout.readline().strip() == "ready" for p in workers)
                for p in workers:
                    p.stdin.close()
                exits = [p.wait(timeout=60) for p in workers]
            finally:
                for p in workers:
                    if p.poll() is None:
                        p.kill()
                        p.wait()
        engine = create_engine(url)
        try:
            with engine.connect() as conn:
                models = conn.scalar(text("SELECT count(*) FROM models WHERE version='densenet121-res224-all'"))
            if any(exits) or models != 1:
                failures.append((attempt, exits, models))
        finally:
            engine.dispose()
    assert not failures
