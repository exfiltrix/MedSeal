from tests.conftest import admin_headers, xray_png


def test_device_sees_own_seals_only(client, device):
    other = client.post("/api/devices", json={"name": "two", "hospital": device["hospital"]},
                        headers=admin_headers()).json()
    b = {"Authorization": f"Bearer {other['token']}"}
    for i, auth in enumerate((device["auth"], b)):
        assert client.post("/api/seal", files={"file": ("img.png", xray_png(seed=i))}, headers=auth).status_code == 200
    for auth, owner in [(device["auth"], device), (b, other)]:
        rows = client.get("/api/seals?limit=1", headers=auth).json()
        assert [r["device_id"] for r in rows] == [owner["id"]]
    assert len(client.get("/api/seals", headers=admin_headers()).json()) == 2
    client.post(f"/api/devices/{other['id']}/revoke", headers=admin_headers())
    assert client.get("/api/seals", headers=b).status_code == 403
