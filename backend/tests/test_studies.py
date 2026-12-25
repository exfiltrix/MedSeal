"""Ultrasound / endoscopy / EEG readings: rules, the trusted-image gate, per-model shield and crash test."""
import base64
import io
import json

import numpy as np
import pytest
from PIL import Image

from app import db
from app.ai import analysis, hooks, studies
from app.config import settings
from app.models import AIModel, CrashTest
from app.passport import report
from tests.conftest import xray_png

QUALITY = {"n_test": 10, "split": "by patient", "findings": {}}


def _read(key: str, scores: dict) -> dict:
    s = studies.STUDIES[key]
    return analysis.read(scores, s.specialty, s.urgent, studies.FINDING_THRESHOLD, studies.HIGH_RISK_THRESHOLD)


@pytest.mark.parametrize("key,scores,risk,specialty", [
    ("breast_ultrasound", {"Breast malignancy": 0.7}, "medium", "oncology"),
    ("breast_ultrasound", {"Breast malignancy": 0.95}, "high", "oncology"),
    ("endoscopy", {"Polyp": 0.6, "Esophagitis": 0.1, "Ulcerative colitis": 0.1}, "medium", "gastroenterology"),
    ("eeg", {"Seizure activity": 0.55}, "high", "neurology"),  # urgent whatever the score
    ("eeg", {"Seizure activity": 0.2}, "none", "general_practice"),
])
def test_referral_rules(key, scores, risk, specialty):
    r = _read(key, scores)
    assert (r["risk"], r["referrals"][0]["specialty"]) == (risk, specialty)
    assert r["experimental"] is True


def test_every_finding_has_a_specialty():
    for s in studies.STUDIES.values():
        assert set(s.findings) == set(s.specialty) and s.urgent <= set(s.findings)


@pytest.fixture
def ai(monkeypatch):
    state = {"attack": False, "calls": []}

    def run_study(study, image):
        state["calls"].append(study)
        return ({"attack_suspected": state["attack"], "score": 0, "threshold": 1},
                _read("endoscopy", {"Polyp": 0.8, "Esophagitis": 0, "Ulcerative colitis": 0}) | {"quality": QUALITY})

    def xray_only(px):
        raise AssertionError("an X-ray model must not see another study type")

    monkeypatch.setattr(settings, "ai_enabled", True)
    monkeypatch.setattr(hooks, "run_study", run_study)
    for name in ("run_detective", "run_shield", "run_analysis"):
        monkeypatch.setattr(hooks, name, xray_only)
    return state


def _seal(client, device, data):
    s = client.post("/api/seal", files={"file": ("x.png", data)}, headers=device["auth"]).json()
    return client.get(s["download_url"], headers=device["auth"]).content


def _verify(client, data, study):
    return client.post("/api/verify", files={"file": ("x.png", data)}, data={"study": study})


def _colour_png(seed: int = 1) -> bytes:
    small = np.random.default_rng(seed).integers(0, 256, (16, 16, 3), dtype=np.uint8)
    buf = io.BytesIO()
    Image.fromarray(small).resize((256, 256), Image.Resampling.BICUBIC).save(buf, "PNG")
    return buf.getvalue()


def test_sealed_colour_endoscopy_image_is_read(client, device, ai):
    r = _verify(client, _seal(client, device, _colour_png()), "endoscopy").json()
    assert (r["status"], r["study"], r["analysis"]["status"]) == ("authentic", "endoscopy", "done")
    assert r["analysis"]["referrals"][0]["specialty"] == "gastroenterology"
    assert r["analysis"]["quality"] == QUALITY
    assert r["detective"] is None and "ai_note" not in r
    preview = np.asarray(Image.open(io.BytesIO(base64.b64decode(r["preview_png"]))))
    assert (preview[..., 0] != preview[..., 1]).any()  # shown in colour, as a doctor reads it


def test_untrusted_image_is_never_read(client, device, ai):
    assert _verify(client, _colour_png(2), "endoscopy").json()["analysis"] == {"status": "blocked", "reason": "unsigned"}
    sealed = _seal(client, device, _colour_png(3))
    ai["attack"] = True
    assert _verify(client, sealed, "endoscopy").json()["analysis"] == {"status": "blocked", "reason": "attack_suspected"}


def test_unknown_study_is_rejected(client):
    assert _verify(client, xray_png(), "echo").status_code == 422


def test_untrained_model_blocks_the_reading_and_keeps_the_verdict(client, device, monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "ai_enabled", True)
    monkeypatch.setattr(settings, "detective_weights", tmp_path / "detective.pt")
    r = _verify(client, _seal(client, device, _colour_png(4)), "endoscopy").json()
    assert r["status"] == "authentic" and r["shield"] is None
    assert r["analysis"] == {"status": "blocked", "reason": "shield_unavailable"}


def test_models_are_listed_with_the_xray_model_first(client):
    versions = [m["version"] for m in client.get("/api/models").json()]
    assert versions == ["densenet121-res224-all", *(s.version for s in studies.STUDIES.values())]


def test_passport_uses_the_shield_measured_on_its_own_model(client, monkeypatch, tmp_path):
    """A calibration made on the X-ray network must not certify another network."""
    entry = {"attacks_that_fooled_model": 40, "detected_count": 10, "detected": 0.25}
    shield = {"method": "m", "threshold": 1.0, "dataset": "d", "n_held_out": 100, "false_positive_count": 1,
              "false_positive_rate": 0.01, "detection_rate": {"pgd": {"1": entry}, "fgsm": {"1": entry}}}
    (tmp_path / "endoscopy.json").write_text(json.dumps({"shield": shield}))
    monkeypatch.setattr(studies, "METRICS_DIR", tmp_path)
    s = studies.STUDIES["endoscopy"]
    with db.SessionLocal() as session:
        m = session.query(AIModel).filter_by(version=s.version).one()
        ct = CrashTest(model_id=m.id, n_images=50, robustness_score=0.0, status="done", results_json=json.dumps({
            "n_images": 50, "method": "pgd", "pathology": "Polyp", "flip_rate": {"1": 1.0}, "psnr": {"1": 50.0}}))
        session.add(ct)
        session.commit()
        built = report.build(session, m, ct)
    assert built["shield"]["detection_pgd_eps1"] == 0.25 and built["shield"]["compatible"] is False
    assert built["verdict"] == "not_allowed"


# --- with the trained weights (skipped where they are absent) ---------------------------------------


@pytest.mark.ai
@pytest.mark.parametrize("key", list(studies.STUDIES))
def test_trained_model_reads_and_can_be_attacked(key):
    pytest.importorskip("torch")
    from app.ai import research
    from app.imaging import load_image

    s = studies.STUDIES[key]
    if not research.available(s) or not s.test_dir.is_dir():
        pytest.skip(f"{key} is not trained: python -m scripts.train_research {key}")
    path = next((s.test_dir / "sick").glob("*.png"))
    r = research.check(s, load_image(path.read_bytes()))
    assert set(r["scores"]) == set(s.findings) and all(0 <= v <= 1 for v in r["scores"].values())
    result = research.run(key, 8, [1], "pgd")
    assert 0 <= result["robustness_score"] <= 10 and result["pathology"] == s.findings[0]
    assert result["flip_rate"]["1"] > 0  # an undefended network flips at 1 px
    assert min(result["psnr"].values()) > 40


@pytest.mark.ai
def test_published_quality_is_better_than_guessing():
    for s in studies.STUDIES.values():
        m = studies.metrics(s)
        if m is None:
            pytest.skip(f"{s.key} has no metrics yet")
        for q in m["test"]["findings"].values():
            assert q["auc"] > 0.7
