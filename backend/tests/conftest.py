import io
import os

import numpy as np
import pydicom
import pytest
from fastapi.testclient import TestClient
from PIL import Image
from pydicom.data import get_testdata_file

from app.config import settings


# MEDSEAL_TEST_DB_URL=postgresql+psycopg://... runs the whole suite on PostgreSQL (its public schema
# is wiped before every test); unset, every test gets its own throwaway SQLite file.
TEST_DB_URL = os.environ.get("MEDSEAL_TEST_DB_URL", "")


def fresh_database(tmp_path) -> str:
    if not TEST_DB_URL.startswith("postgresql"):
        return f"sqlite:///{tmp_path / 'rehearsal.db'}"
    from sqlalchemy import create_engine, text

    from app import db

    if db.engine is not None:
        db.engine.dispose()  # drop pooled connections that would block DROP SCHEMA
    engine = create_engine(TEST_DB_URL, isolation_level="AUTOCOMMIT")
    with engine.connect() as conn:
        conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    engine.dispose()
    return TEST_DB_URL


ADMIN_TOKEN = "test-admin-token"
DOCTOR_TOKEN = "test-doctor-token"


@pytest.fixture(autouse=True)
def isolated_defaults(tmp_path, monkeypatch):
    """An implicit init_engine() in a test must never open a developer database."""
    monkeypatch.setattr(settings, "db_url", f"sqlite:///{tmp_path / 'default.db'}")
    monkeypatch.setenv("MEDSEAL_DB_URL", settings.db_url)
    monkeypatch.setattr(settings, "watch_hospitals", {})


@pytest.fixture
def client(tmp_path, monkeypatch):
    """API client with its own SQLite file, key dir and storage dir."""
    monkeypatch.setattr(settings, "db_url", fresh_database(tmp_path))
    monkeypatch.setattr(settings, "keys_dir", tmp_path / "keys")
    monkeypatch.setattr(settings, "storage_dir", tmp_path / "storage")
    monkeypatch.setattr(settings, "root_key_path", tmp_path / "root.pem")
    monkeypatch.setattr(settings, "root_pubkey_path", tmp_path / "root.pub")
    monkeypatch.setattr(settings, "anchor_path", tmp_path / "anchors.jsonl")
    monkeypatch.setattr(settings, "require_device_cert", True)
    monkeypatch.setattr(settings, "ai_enabled", False)  # AI tests switch it on themselves
    monkeypatch.setattr(settings, "admin_token", ADMIN_TOKEN)
    monkeypatch.setattr(settings, "doctor_token", DOCTOR_TOKEN)
    monkeypatch.setattr(settings, "watch_enabled", False)  # tests call watcher.run_once() themselves
    monkeypatch.setattr(settings, "watch_dir", tmp_path / "watch")
    monkeypatch.setattr(settings, "warmup", False)
    # Never touch a real chain from tests, even if backend/.env configures one.
    for name in ("rpc_url", "contract_address", "anchor_private_key", "anchor_key_label"):
        monkeypatch.setattr(settings, name, "")
    monkeypatch.setattr(settings, "anchor_enabled", False)  # tests call anchoring.run_batch() themselves
    monkeypatch.setattr(settings, "rate_limit_per_min", 0)  # test_threats switches it on itself
    from app.main import app

    with TestClient(app) as c:
        yield c


def admin_headers():
    return {"Authorization": f"Bearer {ADMIN_TOKEN}"}


def doctor_headers():
    """The doctor's cabinet (/inbox, /automation) requires its own token — never anonymous."""
    return {"Authorization": f"Bearer {DOCTOR_TOKEN}"}


@pytest.fixture
def chain(client):
    """In-memory MedSealAnchor contract, used by /verify and the anchoring service for this test."""
    from app.anchor.chain import MemoryChain, set_chain

    c = MemoryChain()
    set_chain(c)
    yield c
    set_chain(None)


@pytest.fixture
def device(client):
    """A device plus its bearer token (device['token'], device['auth'] header dict) for POST /seal."""
    r = client.post(
        "/api/devices",
        json={"name": "KT-01", "hospital": "Namangan viloyat shifoxonasi"},
        headers=admin_headers(),
    )
    assert r.status_code == 201
    body = r.json()
    body["auth"] = {"Authorization": f"Bearer {body['token']}"}
    return body


@pytest.fixture
def ct_path():
    return get_testdata_file("CT_small.dcm")


@pytest.fixture
def ct_dataset(ct_path):
    return pydicom.dcmread(ct_path)


def xray_png(size=512, seed=0) -> bytes:
    """Synthetic 8-bit 'X-ray' PNG (smooth gradient + noise)."""
    rng = np.random.default_rng(seed)
    yy, xx = np.mgrid[0:size, 0:size]
    px = 60 + 120 * np.exp(-(((yy - size / 2) / (size / 3)) ** 2 + ((xx - size / 2) / (size / 4)) ** 2))
    px = np.clip(px + rng.normal(0, 8, px.shape), 0, 255).astype(np.uint8)
    buf = io.BytesIO()
    Image.fromarray(px, "L").save(buf, "PNG")
    return buf.getvalue()


def png_pixels(data: bytes) -> np.ndarray:
    return np.array(Image.open(io.BytesIO(data)))


def replace_png_pixels(sealed: bytes, px: np.ndarray) -> bytes:
    """Same PNG (keeps the medseal_uid chunk) with new pixels: what an attacker's editor would produce."""
    img = Image.open(io.BytesIO(sealed))
    from PIL import PngImagePlugin

    info = PngImagePlugin.PngInfo()
    for k, v in img.text.items():
        info.add_text(k, v)
    buf = io.BytesIO()
    Image.fromarray(px, img.mode).save(buf, "PNG", pnginfo=info)
    return buf.getvalue()
