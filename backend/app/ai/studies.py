"""Study types MedSeal's AI can read. Torch-free: definitions, measured metrics, referral rules.

`chest_xray` is the torchxrayvision model (app/ai/model.py). The others are small research
classifiers trained by scripts/train_research.py on openly licensed data (commercial use allowed
with attribution); their measured quality is committed in research_metrics/<study>.json and is
returned with every reading, so nobody has to take a number on trust.
"""
import json
from dataclasses import dataclass
from pathlib import Path

from app.config import settings

CHEST_XRAY = "chest_xray"
METRICS_DIR = Path(__file__).parent / "research_metrics"


@dataclass(frozen=True)
class Study:
    key: str
    findings: tuple[str, ...]  # model outputs; the first one is attacked in the crash test
    specialty: dict[str, str]
    urgent: frozenset[str]  # findings that mean "today", whatever the score
    modalities: frozenset[str]  # DICOM Modality values this model may read (a PNG carries none)
    name: str
    source: str
    intended_use: str

    @property
    def version(self) -> str:
        return f"medseal-{self.key.replace('_', '-')}-v1"

    @property
    def metrics_path(self) -> Path:
        return METRICS_DIR / f"{self.key}.json"

    @property
    def weights_path(self) -> Path:
        return settings.detective_weights.parent / f"research_{self.key}.pt"

    @property
    def test_dir(self) -> Path:
        return settings.data_dir / "research" / self.key / "test"


STUDIES = {s.key: s for s in (
    Study(
        key="breast_ultrasound",
        findings=("Breast malignancy",),
        specialty={"Breast malignancy": "oncology"},
        urgent=frozenset(),
        modalities=frozenset({"US"}),
        name="MedSeal Breast Ultrasound ResNet18",
        source="BreastMNIST / BUSI (CC BY 4.0)",
        intended_use="Breast ultrasound, suspected malignancy (research model, not a medical device)",
    ),
    Study(
        key="endoscopy",
        findings=("Polyp", "Esophagitis", "Ulcerative colitis"),
        specialty={k: "gastroenterology" for k in ("Polyp", "Esophagitis", "Ulcerative colitis")},
        urgent=frozenset(),
        modalities=frozenset({"ES"}),
        name="MedSeal Endoscopy ResNet18",
        source="HyperKvasir labelled images (CC BY 4.0)",
        intended_use="GI endoscopy: polyp, esophagitis, ulcerative colitis (research model, not a medical device)",
    ),
    Study(
        key="eeg",
        findings=("Seizure activity",),
        specialty={"Seizure activity": "neurology"},
        urgent=frozenset({"Seizure activity"}),
        modalities=frozenset(),  # DICOM waveforms are not read; EEG comes as a rendered PNG
        name="MedSeal EEG ResNet18",
        source="CHB-MIT Scalp EEG, 8 s windows (CC BY 4.0 / ODC-By)",
        intended_use="8 s, 18-channel EEG strip rendered by MedSeal, seizure activity (research model, not a medical device)",
    ),
)}
KEYS = (CHEST_XRAY, *STUDIES)
BY_VERSION = {s.version: s for s in STUDIES.values()}

# Scores are recalibrated so that 0.5 is the operating point chosen on validation data.
FINDING_THRESHOLD = 0.5
HIGH_RISK_THRESHOLD = 0.9


def metrics(study: Study) -> dict | None:
    return json.loads(study.metrics_path.read_text()) if study.metrics_path.exists() else None


def quality(study: Study) -> dict:
    """The held-out numbers shown next to every reading."""
    m = metrics(study)
    return {"n_test": m["test"]["n"], "split": m["split"], "findings": m["test"]["findings"]}


def applicable(study: Study, image) -> bool:
    if image.kind == "png":
        return True
    return str(getattr(image.dataset, "Modality", "")).upper() in study.modalities
