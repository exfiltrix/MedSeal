"""Hospital boundaries exercised through the same endpoints the site uses."""
from app import db
from app.models import InboxItem
from tests.conftest import admin_headers, doctor_headers, xray_png
from tests.test_accounts import _signed_in


def test_inbox_boundary(client):
    a = _signed_in(client, "dr-a", "doctor", hospital="Alpha")
    b = _signed_in(client, "dr-b", "doctor", hospital="Beta")
    unassigned = _signed_in(client, "unassigned", "doctor")
    path = "/api/inbox"
    files = {"files": ("study.png", xray_png())}
    item = client.post(path + "?hospital=Beta", files=files, headers=a).json()[0]
    uri = f"{path}/{item['id']}"
    assert client.get(uri, headers=a).json()["result"]["preview_png"]
    assert client.get(path + "?hospital=Alpha", headers=b).json() == {
        "items": [], "counts": {"total": 0, "danger": 0, "warning": 0, "ok": 0},
        "volume": {"today": 0, "week": 0, "all": 0},
    }
    own = client.post(path, files=files, headers=b).json()[0]["id"]
    for headers in (b, doctor_headers()):
        for suffix in ("", "/pdf"):
            assert client.get(uri + suffix, headers=headers).status_code == 404
        assert client.post(uri + "/review", headers=headers).status_code == 404
    assert client.post(path + "/batch-pdf", headers=b, json={"ids": [own, item["id"]]}).status_code == 404
    assert client.get(uri, headers=a).json()["reviewed"] is False
    assert client.get(path, headers=unassigned).status_code == 403
    assert client.post(path, headers=unassigned, files=files).status_code == 403
    assert client.get("/api/automation", headers=b).status_code == 403
    assert client.post("/api/automation/run", headers=b).status_code == 403
    with db.SessionLocal() as s:
        s.get(InboxItem, item["id"]).hospital = None
        s.commit()
    assert client.get(uri, headers=a).status_code == 404
    assert client.get(uri, headers=admin_headers()).status_code == 200


def test_web_device_and_ownership(client, device):
    other = client.post("/api/devices", headers=admin_headers(), json={"name": "Web", "hospital": "Beta"}).json()
    a = _signed_in(client, "op-a", "operator", hospital=device["hospital"])
    b = _signed_in(client, "op-b", "operator", hospital="Beta")
    orphan = _signed_in(client, "op-c", "operator")
    files = {"file": ("study.png", xray_png())}
    r = client.post("/api/seal?hospital=Beta", files=files, headers=a | {"X-MedSeal-Operator": "fake"})
    assert r.status_code == 200 and r.json()["device_id"] == device["id"]
    assert client.get(r.json()["download_url"], headers=a).status_code == 200
    assert client.get(r.json()["download_url"], headers=b).status_code == 404
    for headers in (b, {"Authorization": f"Bearer {other['token']}"}):
        conflict = client.post("/api/seal", files=files, headers=headers)
        assert conflict.status_code == 409 and set(conflict.json()) == {"detail"}
    assert client.post("/api/seal", files=files, headers=orphan).status_code == 403
    files = {"file": ("x.png", xray_png(seed=1))}
    assert client.post("/api/seal", files=files, headers=b).json()["device_id"] == other["id"]
    client.post(f"/api/devices/{other['id']}/revoke", headers=admin_headers())
    assert client.post("/api/seal", files=files, headers=b).status_code == 409
    client.post("/api/seal", files=files, headers=device["auth"] | {"X-MedSeal-Operator": "fake"})
    rows = client.get("/api/audit?action=seal", headers=admin_headers()).json()
    assert all("fake" not in r["actor"] for r in rows)
    assert any(r["actor"].endswith("via user:op-a") for r in rows)


def test_mapped_folders(client, tmp_path, monkeypatch):
    from app.automation import watcher
    from app.config import settings

    monkeypatch.setattr(watcher, "SETTLE_S", 0)
    monkeypatch.setattr(settings, "watch_hospitals", {"one": "Alpha", "two": "Beta"}, raising=False)
    a = _signed_in(client, "dr1", "doctor", hospital="Alpha")
    b = _signed_in(client, "dr2", "doctor", hospital="Beta")
    for name in ("one", "two", "unknown"):
        path = settings.watch_dir / name
        for kind in ("scanner", "incoming"):
            (path / kind).mkdir(parents=True)
        (path / "incoming/same.png").write_bytes(xray_png(seed=100))
        (path / "scanner/scan.png").write_bytes(xray_png(seed=len(name) + ord(name[0])))
    one = settings.watch_dir / "one"
    (one / "incoming/leak.png").symlink_to(settings.watch_dir / "two/incoming/same.png")
    untouched = tmp_path / "outside"
    untouched.write_bytes(b"safe")
    (one / "incoming/bait.png").symlink_to(untouched)
    (one / "scanner/bait.png").write_bytes(xray_png(seed=9))
    assert client.post("/api/automation/run?hospital=Beta", headers=a).json()["verified"] == 2
    assert (settings.watch_dir / "two/incoming/same.png").exists()
    assert client.get("/api/automation", headers=b).json()["verified"] == 0
    assert watcher.run_once() == (1, 2)
    assert untouched.read_bytes() == b"safe"
    assert (settings.watch_dir / "unknown/scanner/scan.png").exists()
    first = client.get("/api/inbox", headers=a).json()["items"]
    second = client.get("/api/inbox", headers=b).json()["items"]
    assert len(first) == len(second) == 2
    assert not {r["id"] for r in first} & {r["id"] for r in second}
    assert len({s["device_id"] for s in client.get("/api/seals", headers=admin_headers()).json()}) == 2
    (settings.watch_dir / "alias").symlink_to(settings.watch_dir / "unknown", target_is_directory=True)
    monkeypatch.setattr(settings, "watch_hospitals", {"alias": "Alpha"})
    assert watcher.run_once() == (0, 0)


def test_organisation_details_require_matching_access(client, device):
    from tests.test_api import seal
    from tests.test_passport import add_crash_test

    meta, data = seal(client, device, xray_png())
    a = _signed_in(client, "med1", "doctor", hospital=device["hospital"])
    b = _signed_in(client, "med2", "doctor", hospital="Beta")
    mid = client.get("/api/models").json()[0]["id"]
    add_crash_test(mid)
    p = client.post("/api/passport", headers=admin_headers(),
                    json={"model_id": mid, "organisation": device["hospital"]}).json()
    url = f"/api/passport/{p['id']}"
    for headers in ({}, b, device["auth"]):
        assert client.get("/api/devices", headers=headers).status_code in (401, 403)
        assert client.get("/api/passports", headers=headers).json() == []
        assert client.get(url, headers=headers).status_code == 404
        assert client.get(url + "/pdf", headers=headers).status_code == 404
    assert client.get(url, headers=a).json()["organisation"] == device["hospital"]
    assert client.get(url + "/pdf", headers=a).content.startswith(b"%PDF")
    assert client.get(url + "/verify").json()["valid"]
    assert client.get("/api/devices", headers=admin_headers()).json()[0]["id"] == device["id"]
    for headers in ({}, b):
        result = client.post("/api/verify", headers=headers, files={"file": ("x.png", data)}).json()
        assert result["status"] == "authentic" and result["preview_png"]
        assert result["device"] is result["seal_id"] is None and "sealed_at" not in result
    own = client.post("/api/verify", headers=a, files={"file": ("x.png", data)}).json()
    assert own["device"] == device["name"] and own["seal_id"] == meta["seal_id"]
    item = client.post("/api/inbox", headers=b, files={"files": ("x.png", data)}).json()[0]
    result = client.get(f"/api/inbox/{item['id']}", headers=b).json()["result"]
    assert result["seal_id"] is result["device"] is None
    for path in ("/stats", "/anchors", "/ledger/check", "/check/" + meta["check_token"]):
        response = client.get("/api" + path)
        assert response.status_code == 200
        assert not any(field in response.text for field in ("preview_png", "patient_ref", "file_name", "token_hash"))


def test_production_has_no_implicit_gateway(client, monkeypatch):
    import pytest
    from app.automation import watcher
    from app.config import settings

    monkeypatch.setattr(settings, "env", "production")
    monkeypatch.setattr(settings, "watch_hospitals", {})
    assert watcher.hospitals() == {}
    monkeypatch.setattr(settings, "watch_hospitals", {"east": "Alpha"})
    with db.SessionLocal() as session, pytest.raises(ValueError):
        watcher.gateway_device(session, "Alpha")


def test_blank_organisation_cannot_read_unassigned_reports(client):
    assert client.post("/api/clients", json={"hospital": "   "}, headers=admin_headers()).status_code == 422
