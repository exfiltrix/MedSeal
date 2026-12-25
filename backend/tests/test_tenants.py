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
