"""Train and honestly measure the research classifiers (app/ai/studies.py).

    .venv/bin/python -m scripts.train_research breast_ultrasound|endoscopy|eeg

Data goes to data/research (gitignored), all of it licensed for commercial use with attribution:
  breast/breastmnist_224.npz  zenodo.org/records/10519652 (MedMNIST, CC BY 4.0; official split)
  endo/{valid,test}.zip       huggingface.co/datasets/sahilur/hyper-kvasir-labeled-images (CC BY 4.0)
  eeg/chb8s.h5                huggingface.co/datasets/smam/chb-mit-seizure-windows-2to1 (CC BY 4.0)

Three disjoint parts: train; validation (epoch choice, operating points, shield threshold);
test (touched once, every published number). EEG is split by patient. The other two sets carry no
patient IDs, so their test numbers may be optimistic: `split` in the metrics says so.
Writes weights/research_<study>.pt (gitignored), app/ai/research_metrics/<study>.json (committed)
and the test images used by the crash test (data/research/<study>/test).
"""
import argparse
import io
import json
import shutil
import time
import zipfile
from datetime import datetime, timezone

import numpy as np
import torch
import torch.nn.functional as F
from PIL import Image
from torchvision.models import ResNet18_Weights

from app.ai import research, studies
from app.ai.statistics import clopper_pearson
from app.config import settings
from scripts.train_detective import auc

SEED = 0
RAW = settings.data_dir / "research"
TARGET_SPECIFICITY = 0.9
PERCENTILE = 99
MAX_ATTACKED = 60

ENDO_FINDINGS = {
    "polyps": 0, "dyed-lifted-polyps": 0,
    "esophagitis-a": 1, "esophagitis-b-d": 1,
    "ulcerative-colitis-grade-0-1": 2, "ulcerative-colitis-grade-1": 2, "ulcerative-colitis-grade-1-2": 2,
    "ulcerative-colitis-grade-2": 2, "ulcerative-colitis-grade-2-3": 2, "ulcerative-colitis-grade-3": 2,
}
# Normal views only. Barrett's, hemorrhoids, resection margins etc. are left out: they are neither
# normal nor one of the three findings.
ENDO_NORMAL = {"z-line", "pylorus", "cecum", "retroflex-stomach", "retroflex-rectum", "ileum", "bbps-0-1", "bbps-2-3"}


def load_breast():
    d = np.load(RAW / "breast" / "breastmnist_224.npz")
    out = []
    for part in ("train", "val", "test"):
        x = np.repeat(d[f"{part}_images"][..., None], 3, axis=3)
        out.append((x, (d[f"{part}_labels"] == 0).astype(np.float32)))  # 0 = malignant
    return out, "official MedMNIST split by image (no patient IDs published)"


def load_endoscopy():
    xs, ys = [], []
    for name in ("valid", "test"):
        with zipfile.ZipFile(RAW / "endo" / f"{name}.zip") as z:
            for entry in sorted(z.namelist()):
                if not entry.lower().endswith((".jpg", ".jpeg", ".png")):
                    continue
                label = entry.split("/")[-2].lower()
                if label not in ENDO_FINDINGS and label not in ENDO_NORMAL:
                    continue
                y = np.zeros(3, np.float32)
                if label in ENDO_FINDINGS:
                    y[ENDO_FINDINGS[label]] = 1
                xs.append(research.to_rgb224(np.array(Image.open(io.BytesIO(z.read(entry))).convert("RGB"))))
                ys.append(y)
    x, y = np.stack(xs), np.stack(ys)
    # Exact repeats of a picture must not land on both sides of the split.
    _, first = np.unique(x.reshape(len(x), -1)[:, ::97], axis=0, return_index=True)
    x, y = x[np.sort(first)], y[np.sort(first)]
    rng = np.random.default_rng(SEED)
    part = np.empty(len(x), int)
    group = y @ np.array([1, 2, 3])
    for g in np.unique(group):  # stratified 60 / 15 / 25
        idx = rng.permutation(np.flatnonzero(group == g))
        a, b = int(0.6 * len(idx)), int(0.75 * len(idx))
        part[idx[:a]], part[idx[a:b]], part[idx[b:]] = 0, 1, 2
    return [(x[part == p], y[part == p]) for p in range(3)], "random split by image (no patient IDs published)"


def load_eeg():
    import h5py

    with h5py.File(RAW / "eeg" / "chb8s.h5") as f:
        # chb21 is a second recording of the patient chb01 (PhysioNet): keep them on one side.
        patients = [p for p in sorted(f) if p != "chb21"]
        rng = np.random.default_rng(SEED)
        order = [patients[i] for i in rng.permutation(len(patients))]
        n_test, n_val = round(len(order) * 0.3), max(3, round(len(order) * 0.15))
        groups = (order[n_test + n_val:], order[n_test:n_test + n_val], order[:n_test])
        out = []
        for group in groups:
            xs, ys = [], []
            for p in [q for g in group for q in ((g, "chb21") if g == "chb01" else (g,))]:
                for name, label in (("seizure", 1), ("non_seizure", 0)):
                    for signal in f[p][name][:]:
                        xs.append(research.render_eeg(signal))
                        ys.append([label])
            out.append((np.stack(xs), np.array(ys, np.float32)))
    sizes = "/".join(str(len(g)) for g in groups)
    return out, f"by patient, {sizes} patients in train/validation/test"


LOADERS = {"breast_ultrasound": load_breast, "endoscopy": load_endoscopy, "eeg": load_eeg}


def augment(x: torch.Tensor, study: str) -> torch.Tensor:
    """Brightness/contrast for all; geometry only where it keeps the picture plausible."""
    n = len(x)
    gain = 1 + 0.3 * (torch.rand(n, 1, 1, 1, device=x.device) - 0.5)
    x = ((x - 0.5) * gain + 0.5 + 0.15 * (torch.rand(n, 1, 1, 1, device=x.device) - 0.5)).clamp(0, 1)
    if study == "eeg":  # a strip has a time axis and a channel order: only a small shift in time
        return torch.roll(x, int(torch.randint(-12, 13, ())), dims=3)
    angle = (torch.rand(n, device=x.device) - 0.5) * 0.35
    zoom = 1 - 0.2 * torch.rand(n, device=x.device)
    mirror = torch.where(torch.rand(n, device=x.device) < 0.5, -1.0, 1.0)
    theta = torch.stack([torch.stack([zoom * angle.cos() * mirror, -zoom * angle.sin(), 0 * zoom], 1),
                         torch.stack([zoom * angle.sin() * mirror, zoom * angle.cos(), 0 * zoom], 1)], 1)
    return F.grid_sample(x, F.affine_grid(theta, x.shape, align_corners=False), padding_mode="border", align_corners=False)


@torch.no_grad()
def probabilities(net, x: np.ndarray, device: str) -> np.ndarray:
    net.eval()
    return np.concatenate([torch.sigmoid(research.logits(net, research.to_tensor(x[i:i + 64]).to(device))).cpu().numpy()
                           for i in range(0, len(x), 64)])


def mean_auc(y: np.ndarray, p: np.ndarray) -> float:
    return float(np.mean([auc(y[:, k], p[:, k]) for k in range(y.shape[1])]))


def fit(study: str, train, val, epochs: int, device: str):
    torch.manual_seed(SEED)
    rng = np.random.default_rng(SEED)
    x, y = train
    net = research.build(y.shape[1], ResNet18_Weights.IMAGENET1K_V1).to(device)
    pos = y.sum(0)
    weight = torch.tensor((len(y) - pos) / pos, dtype=torch.float32, device=device).clamp(max=10)
    opt = torch.optim.AdamW(net.parameters(), lr=2e-4, weight_decay=1e-2)
    steps = max(1, len(x) // 32)
    schedule = torch.optim.lr_scheduler.OneCycleLR(opt, 4e-4, total_steps=epochs * steps)
    best, best_state = -1.0, None
    for epoch in range(epochs):
        net.train()
        order = rng.permutation(len(x))
        for s in range(steps):
            idx = order[s * 32:(s + 1) * 32]
            xb = augment(research.to_tensor(x[idx]).to(device), study)
            loss = F.binary_cross_entropy_with_logits(
                research.logits(net, xb), torch.from_numpy(y[idx]).to(device), pos_weight=weight)
            opt.zero_grad()
            loss.backward()
            opt.step()
            schedule.step()
        score = mean_auc(val[1], probabilities(net, val[0], device))
        print(f"epoch {epoch + 1}/{epochs} val AUC {score:.3f}", flush=True)
        if score > best:
            best, best_state = score, {k: v.detach().cpu().clone() for k, v in net.state_dict().items()}
    net = net.cpu()
    net.load_state_dict(best_state)
    net.eval()
    for p in net.parameters():
        p.requires_grad_(False)
    return net


def test_report(y: np.ndarray, p: np.ndarray, findings, op: list[float]) -> dict:
    out = {}
    for k, name in enumerate(findings):
        sick, hit = y[:, k] == 1, p[:, k] >= op[k]
        tp, tn = int((hit & sick).sum()), int((~hit & ~sick).sum())
        out[name] = {
            "auc": round(auc(y[:, k], p[:, k]), 3),
            "n_sick": int(sick.sum()), "n_healthy": int((~sick).sum()),
            "sensitivity": round(tp / sick.sum(), 3), "sensitivity_ci": [round(v, 3) for v in clopper_pearson(tp, int(sick.sum()))],
            "specificity": round(tn / (~sick).sum(), 3), "specificity_ci": [round(v, 3) for v in clopper_pearson(tn, int((~sick).sum()))],
        }
    return out


def shield_report(net, op, val: np.ndarray, test: np.ndarray, dataset: str) -> dict:
    """Same fields as shield_calibration.json, so the passport reads both the same way."""
    with torch.no_grad():
        d = torch.cat([research.raw_distances(net, b) for b in research.to_tensor(val).split(32)]).numpy()
    scales = {k: round(float(np.median(d[:, i])), 4) for i, k in enumerate(research.SQUEEZERS)}
    limit = round(float(np.percentile((d / np.array(list(scales.values()))).max(axis=1), PERCENTILE)), 3)
    x = research.to_tensor(test)
    false_alarms = int((research.shield_scores(net, x, scales) > limit).sum())
    with torch.no_grad():
        sick = torch.cat([research.scores(net, b, op)[:, 0] >= 0.5 for b in x.split(32)])

    def measure(xs: torch.Tensor, is_sick: bool) -> dict:
        res = {}
        for method in ("fgsm", "pgd"):
            res[method] = {}
            for eps in (0.5, 1, 2, 4):
                fooled = caught = 0
                for b in xs.split(research.BATCH):
                    xa = research.attack(net, b, 0, eps, op, method)
                    won = research.flipped(net, xa, 0, op, is_sick)
                    if won.any():
                        fooled += int(won.sum())
                        caught += int((research.shield_scores(net, xa[won], scales) > limit).sum())
                res[method][f"{eps:g}"] = {"attacks_that_fooled_model": fooled, "detected_count": caught,
                                           "detected": round(caught / fooled, 3) if fooled else None}
        return res

    return {
        "method": "max over squeezers (" + ", ".join(research.SQUEEZERS) + ") of the L1 distance of this model's "
                  "logits, each divided by its median on clean validation images",
        "squeezers": list(research.SQUEEZERS), "scales": scales, "threshold": limit, "percentile": PERCENTILE,
        "dataset": dataset, "n_calibration": len(val), "n_held_out": len(test),
        "false_positive_count": false_alarms, "false_positive_rate": round(false_alarms / len(test), 3),
        "detection_rate": measure(x[~sick][:MAX_ATTACKED], False),
        "detection_rate_reverse": measure(x[sick][:MAX_ATTACKED], True),
        "adaptive_attack_tested": False,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("study", choices=list(studies.STUDIES))
    ap.add_argument("--epochs", type=int, default=12)
    args = ap.parse_args()
    study, t0 = studies.STUDIES[args.study], time.time()
    device = "mps" if torch.backends.mps.is_available() else "cpu"
    (train, val, test), split = LOADERS[study.key]()
    print(f"{study.key}: {len(train[0])}/{len(val[0])}/{len(test[0])} images, {split}; {device}", flush=True)

    net = fit(study.key, train, val, args.epochs, device)
    p_val, p_test = probabilities(net, val[0], "cpu"), probabilities(net, test[0], "cpu")
    # Operating point: 90% specificity on validation, never tuned on the test part.
    op = [round(float(np.clip(np.quantile(p_val[val[1][:, k] == 0, k], TARGET_SPECIFICITY), 0.02, 0.98)), 4)
          for k in range(len(study.findings))]
    report = test_report(test[1], p_test, study.findings, op)
    print(json.dumps(report, indent=1), flush=True)
    shield = shield_report(net, op, val[0], test[0], f"{study.source}, held-out test images")

    study.weights_path.parent.mkdir(parents=True, exist_ok=True)
    torch.save({k: v.half() if v.is_floating_point() else v for k, v in net.state_dict().items()}, study.weights_path)
    if study.test_dir.exists():
        shutil.rmtree(study.test_dir)
    for i, (img, y) in enumerate(zip(test[0], test[1])):
        folder = study.test_dir / ("sick" if y.any() else "healthy")
        folder.mkdir(parents=True, exist_ok=True)
        Image.fromarray(img if study.key == "endoscopy" else img[..., 0]).save(folder / f"{i:04d}.png")
    studies.METRICS_DIR.mkdir(exist_ok=True)
    study.metrics_path.write_text(json.dumps({
        "model": "ResNet18 (ImageNet init), 224x224",
        "trained_on": study.source,
        "split": split,
        "n_train": len(train[0]), "n_validation": len(val[0]),
        "operating_points": dict(zip(study.findings, op)),
        "test": {"n": len(test[0]), "findings": report},
        "shield": shield,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }, indent=2) + "\n")
    pgd = shield["detection_rate"]["pgd"]["1"], shield["detection_rate_reverse"]["pgd"]["1"]
    print(f"shield: false alarms {shield['false_positive_rate']}, PGD eps1 {pgd}; {time.time() - t0:.0f} s")


if __name__ == "__main__":
    main()
