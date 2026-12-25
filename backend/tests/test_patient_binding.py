"""The seal belongs to one patient: a changed ID, name or birth date is reported (CRY-01)."""
import io
import json

import pydicom
import pytest

from app import db
from app.config import settings
from app.imaging import load_image
from app.models import Seal
from app.seal import ledger
from tests.conftest import xray_png
from tests.test_api import seal, verify

FRIEND = {"PatientID": "A-1", "PatientName": "Ivanov^Ivan", "PatientBirthDate": "20000101"}


@pytest.fixture(autouse=True)
def salt(monkeypatch):
    monkeypatch.setattr(settings, "patient_salt", "stable-test-salt")


def dicom(path, **tags) -> bytes:
    ds = pydicom.dcmread(path)
    for tag in FRIEND:
        if tag in ds:
            del ds[tag]
    for tag, value in tags.items():
        setattr(ds, tag, value)
    buf = io.BytesIO()
    ds.save_as(buf)
    return buf.getvalue()


@pytest.mark.parametrize("change", [
    {"PatientName": "Petrov^Petr"}, {"PatientBirthDate": "20010101"}, {"PatientID": "B-2"},
])
def test_one_changed_field_is_a_different_patient(client, device, ct_path, change):
    seal(client, device, dicom(ct_path, **FRIEND), "a.dcm")
    result = verify(client, dicom(ct_path, **FRIEND | change), "a.dcm")
    assert (result["status"], result["reason"], result["patient_check"]) == ("tampered", "patient_mismatch", "mismatch")
    assert result["changed_tiles"] == []


def test_same_patient_written_differently_matches(client, device, ct_path):
    seal(client, device, dicom(ct_path, **FRIEND), "a.dcm")
    result = verify(client, dicom(ct_path, **FRIEND | {"PatientName": "IVANOV  IVAN"}), "a.dcm")
    assert (result["status"], result["patient_check"]) == ("authentic", "matched")


def test_missing_or_added_fields_never_confirm_the_patient(client, device, ct_path):
    _, sealed = seal(client, device, dicom(ct_path, **FRIEND), "a.dcm")
    partial = {k: v for k, v in FRIEND.items() if k != "PatientName"}
    for upload in (sealed, dicom(ct_path, **partial)):
        result = verify(client, upload, "a.dcm")
        assert (result["status"], result["patient_check"]) == ("authentic", "not_available")


def test_name_added_to_a_seal_without_one_is_not_confirmed(client, device, ct_path):
    seal(client, device, dicom(ct_path, PatientID="A-1"), "a.dcm")
    assert verify(client, dicom(ct_path, **FRIEND), "a.dcm")["patient_check"] == "not_available"


def test_resealing_under_another_name_is_refused(client, device, ct_path):
    first, _ = seal(client, device, dicom(ct_path, **FRIEND), "a.dcm")
    again, _ = seal(client, device, dicom(ct_path, **FRIEND), "a.dcm")
    assert again["uid"] == first["uid"]
    other = dicom(ct_path, **FRIEND | {"PatientName": "Petrov^Petr"})
    new_uid = dicom(ct_path, **FRIEND | {"PatientName": "Petrov^Petr", "SOPInstanceUID": "1.2.3.4.5"})
    for data in (other, new_uid):
        r = client.post("/api/seal", files={"file": ("a.dcm", data)}, headers=device["auth"])
        assert r.status_code == 409 and "different patient" in r.json()["detail"]


def test_png_and_missing_salt_do_not_confirm(client, device, ct_path, monkeypatch):
    _, png = seal(client, device, xray_png(seed=3))
    assert verify(client, png)["patient_check"] == "not_available"
    monkeypatch.setattr(settings, "patient_salt", "")
    seal(client, device, dicom(ct_path, **FRIEND), "a.dcm")
    result = verify(client, dicom(ct_path, **FRIEND | {"PatientName": "Petrov^Petr"}), "a.dcm")
    assert result["patient_check"] == "not_available"


@pytest.mark.parametrize("attack", ["refs", "downgrade"])
def test_insider_cannot_drop_the_binding(client, device, ct_path, attack):
    """Editing the hashes, or relabelling the row as v2, breaks the signature even with a repaired chain."""
    seal(client, device, dicom(ct_path, **FRIEND), "a.dcm")
    with db.SessionLocal() as session:
        row = session.query(Seal).one()
        assert row.sig_version == 3 and "Ivan" not in ledger.record_bytes(row).decode()
        assert set(json.loads(row.patient_refs)) == {"name", "birth"}
        if attack == "refs":
            row.patient_refs = "{}"
        else:
            row.sig_version = 2
        row.entry_hash = ledger.entry_hash(row.prev_hash, row)
        session.commit()
    result = verify(client, dicom(ct_path, **FRIEND), "a.dcm")
    assert (result["status"], result["reason"]) == ("forged", "bad_signature")


def test_version_2_seal_still_verifies(client, device, ct_path):
    from scripts.rewrite_history_demo import _resign

    seal(client, device, dicom(ct_path, **FRIEND), "a.dcm")
    with db.SessionLocal() as session:
        row = session.query(Seal).one()
        row.sig_version, row.patient_refs = 2, "{}"
        _resign(row)
        row.entry_hash = ledger.entry_hash(row.prev_hash, row)
        session.commit()
    same_id = verify(client, dicom(ct_path, PatientID="A-1"), "a.dcm")
    assert (same_id["status"], same_id["patient_check"]) == ("authentic", "matched")
    assert verify(client, dicom(ct_path, **FRIEND), "a.dcm")["patient_check"] == "not_available"
    assert verify(client, dicom(ct_path, PatientID="B-2"), "a.dcm")["reason"] == "patient_mismatch"


def test_demo_files_differ_only_in_name(ct_path, tmp_path, monkeypatch):
    from scripts import patient_swap_demo

    monkeypatch.setattr("sys.argv", ["x", str(ct_path), "--out", str(tmp_path)])
    patient_swap_demo.main()
    a, b = (load_image((tmp_path / f).read_bytes()) for f in ("friend.dcm", "renamed.dcm"))
    assert (a.px == b.px).all() and a.uid == b.uid and a.patient_id == b.patient_id
    assert a.patient_name != b.patient_name
