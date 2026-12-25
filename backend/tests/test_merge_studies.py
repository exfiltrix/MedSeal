"""Where the study types meet hospital scoping and the patient binding."""
import json

from app import db
from app.ai import studies
from app.models import AIModel, CrashTest
from tests.conftest import admin_headers, xray_png


def test_study_choice_does_not_widen_what_the_public_sees(client, device):
    sealed = client.post("/api/seal", files={"file": ("x.png", xray_png())}, headers=device["auth"]).json()
    data = client.get(sealed["download_url"], headers=device["auth"]).content
    r = client.post("/api/verify", files={"file": ("x.png", data)}, data={"study": "eeg"}).json()
    assert (r["status"], r["study"]) == ("authentic", "eeg")
    assert r["device"] is None and r["seal_id"] is None and "sealed_at" not in r


def test_every_builtin_model_can_get_a_passport(client):
    result = {"n_images": 50, "method": "pgd", "eps": [1], "pathology": "Polyp", "flip_rate": {"1": 1.0},
              "flip_rate_reverse": {"1": 1.0}, "n_images_reverse": 20, "psnr": {"1": 50.0}}
    with db.SessionLocal() as s:
        ids = [s.query(AIModel).filter_by(version=x.version).one().id for x in studies.STUDIES.values()]
        for i in ids:
            s.add(CrashTest(model_id=i, n_images=50, robustness_score=0.0, status="done", results_json=json.dumps(result)))
        s.commit()
    for i in ids:
        r = client.post("/api/passport", json={"model_id": i}, headers=admin_headers())
        assert r.status_code == 201, r.text
        assert r.json()["verdict"] != "allowed"
