import subprocess
import sys

from tests.conftest import admin_headers, xray_png


def test_tamper_demo_keeps_seal_and_is_caught(client, device, tmp_path):
    seal = client.post("/api/seal", files={"file": ("x.png", xray_png())}, headers=device["auth"]).json()
    sealed = tmp_path / "x.png"
    sealed.write_bytes(client.get(seal["download_url"], headers=device["auth"]).content)

    subprocess.run([sys.executable, "-m", "scripts.tamper_demo", str(sealed)], check=True, capture_output=True)

    r = client.post("/api/verify", headers=admin_headers(), files={"file": ("t.png", (tmp_path / "x_tampered.png").read_bytes())}).json()
    assert r["status"] == "tampered" and r["seal_id"] == seal["seal_id"]
    assert 0 < len(r["changed_tiles"]) < 20  # a local edit, not the whole image


def test_rewrite_cli_refuses_normal_database(tmp_path, monkeypatch):
    import pytest
    from app.config import settings
    from scripts import rewrite_history_demo

    db_path = tmp_path / "ordinary.db"
    monkeypatch.setattr(settings, "db_url", "sqlite:///" + str(db_path))
    monkeypatch.setattr(sys, "argv", ["rewrite_history_demo", "1"])
    with pytest.raises(SystemExit, match="rehearsal"):
        rewrite_history_demo.main()
    assert not db_path.exists()
