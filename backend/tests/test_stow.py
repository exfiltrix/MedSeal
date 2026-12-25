"""Restricted DICOMweb store service for a certified PACS gateway."""
import copy
import io
from pathlib import Path

import numpy as np
from pydicom.uid import generate_uid

from app.config import settings
from tests.conftest import admin_headers, xray_png
from tests.test_accounts import _signed_in

PATH = "/api/dicom-web/studies"
BOUNDARY = "a" * 36 + "-" + "b" * 36  # Orthanc 1.13 uses two UUIDs
TYPE = f'multipart/related; type="application/dicom"; boundary={BOUNDARY}'


def send(client, auth, *images, path=PATH):
    marker = b"--" + BOUNDARY.encode()
    body = b"".join(marker + b"\r\nContent-Type: application/dicom\r\n\r\n" + data + b"\r\n"
                    for data in images) + marker + b"--\r\n"
    return client.post(path, content=body, headers={"Content-Type": TYPE, **auth})


def test_store_for_registered_hospital(client, device, ct_path, ct_dataset):
    data = Path(ct_path).read_bytes()
    doctor = _signed_in(client, "dr-source", "doctor", hospital=device["hospital"])
    foreign = _signed_in(client, "dr-other", "doctor", hospital="Other")
    for invalid in ({}, doctor, admin_headers()):
        assert send(client, invalid, data).status_code in (401, 403)
    assert send(client, device["auth"], data, path=PATH + "/1.2.3").status_code == 409
    for _ in range(2):
        res = send(client, device["auth"], data, path=PATH + "/" + ct_dataset.StudyInstanceUID + "?hospital=Other")
        assert res.status_code == 200
        assert res.headers["content-type"] == "application/dicom+json"
        assert res.json()["00081199"]["Value"][0]["00081155"]["Value"] == [ct_dataset.SOPInstanceUID]
    items = client.get("/api/inbox", headers=doctor).json()["items"]
    assert len(items) == 1 and items[0]["status"] == "authentic"
    assert client.get("/api/inbox", headers=foreign).json()["items"] == []
    other = client.post("/api/devices", json={"name": "gateway", "hospital": "Other"}, headers=admin_headers()).json()
    auth = {"Authorization": "Bearer " + other["token"]}
    assert send(client, auth, data).status_code == 409
    assert client.get("/api/seals", headers=auth).json() == []
    client.post(f"/api/devices/{device['id']}/revoke", headers=admin_headers())
    assert send(client, device["auth"], data).status_code == 403


def test_store_limits_and_partial_response(client, device, ct_path, monkeypatch):
    data = Path(ct_path).read_bytes()
    auth = device["auth"]
    assert client.post(PATH, content=data, headers=auth).status_code == 415
    assert send(client, auth, xray_png()).status_code == 409
    response = send(client, auth, data, b"not DICOM")
    assert response.status_code == 202
    assert "00081198" in response.json() and "00081199" in response.json()
    assert client.post(PATH, content=b"--" + BOUNDARY.encode() + b"\r\n", headers={"Content-Type": TYPE, **auth}).status_code == 400
    monkeypatch.setattr(settings, "max_upload_bytes", 1024)
    assert send(client, auth, data).status_code == 413


def _slice(ct_dataset, pixels) -> bytes:
    ds = copy.deepcopy(ct_dataset)
    ds.SOPInstanceUID = ds.file_meta.MediaStorageSOPInstanceUID = generate_uid()
    ds.Rows, ds.Columns = pixels.shape
    ds.PixelData = pixels.astype(np.int16).tobytes()
    out = io.BytesIO()
    ds.save_as(out)
    return out.getvalue()


def test_mostly_blank_slices_are_not_taken_for_copies(client, device, ct_dataset):
    """Different slices share only the empty background. An edited copy is still refused, also when
    the edit is in the background: that must not count as the very same image."""
    def pixels(seed):
        px = np.zeros((512, 512), np.int16)
        px[160:352, 160:352] = np.random.default_rng(seed).integers(500, 1500, (192, 192))
        return px

    first = pixels(1)
    res = send(client, device["auth"], *[_slice(ct_dataset, p) for p in (first, pixels(2), pixels(3))])
    assert res.status_code == 200 and len(res.json()["00081199"]["Value"]) == 3
    edited, marked = first.copy(), first.copy()
    edited[200:210, 200:210] = 0
    marked[5:15, 5:15] = 900
    for px in (edited, marked):
        assert send(client, device["auth"], _slice(ct_dataset, px)).status_code == 409
    rows = client.get("/api/audit?action=stow", headers=admin_headers()).json()
    assert "rejected: 409 seal conflict" in [r["result"] for r in rows]
