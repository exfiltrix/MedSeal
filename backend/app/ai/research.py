"""Research classifiers for ultrasound, endoscopy and EEG (see app/ai/studies.py).

Tensors are [N, 3, 224, 224] in 0..1; one 0-255 pixel step = 1/255. The shield and the attacks are
the chest X-ray ones (feature squeezing, FGSM/PGD) applied to these models, with a threshold
calibrated per model: a threshold measured on another network would mean nothing here.
"""
import threading
import time
from functools import lru_cache

import cv2
import numpy as np
import torch
from torch import nn
from torchvision.models import resnet18

from app.ai import shield, studies
from app.ai.attacks import psnr as _psnr_norm
from app.ai.model import PX_TO_NORM, to_unit255
from app.imaging import ImageError, LoadedImage, display_pixels, load_image
from app.verify.preview import png_b64

SIZE = 224
SQUEEZERS = shield.SQUEEZERS
SCORE_EPS = 1.0
BATCH = 8
MEAN = torch.tensor([0.485, 0.456, 0.406]).view(1, 3, 1, 1)
STD = torch.tensor([0.229, 0.224, 0.225]).view(1, 3, 1, 1)
_LOCK = threading.Lock()


class ResearchError(Exception):
    pass


def build(n_findings: int, weights=None) -> nn.Module:
    net = resnet18(weights=weights)
    net.fc = nn.Linear(net.fc.in_features, n_findings)
    return net


def available(study: studies.Study) -> bool:
    return study.weights_path.exists() and study.metrics_path.exists()


@lru_cache(maxsize=None)
def load(key: str) -> nn.Module:
    study = studies.STUDIES[key]
    net = build(len(study.findings))
    state = torch.load(study.weights_path, map_location="cpu", weights_only=True)
    net.load_state_dict({k: v.float() if v.is_floating_point() else v for k, v in state.items()})
    net.eval()
    for p in net.parameters():
        p.requires_grad_(False)
    return net


# ---------------------------------------------------------------- input


def to_rgb224(px: np.ndarray) -> np.ndarray:
    """Any PNG/DICOM pixels -> 224x224x3 uint8, the picture the model sees."""
    if px.ndim == 3 and px.shape[-1] >= 3:
        rgb = px[..., :3]
        if rgb.dtype != np.uint8:
            rgb = to_unit255(rgb).round().astype(np.uint8)
    else:
        grey = px[..., 0] if px.ndim == 3 else px
        rgb = np.repeat(to_unit255(grey).round().astype(np.uint8)[..., None], 3, axis=2)
    if rgb.shape[:2] != (SIZE, SIZE):
        shrink = min(rgb.shape[:2]) > SIZE
        rgb = cv2.resize(np.ascontiguousarray(rgb), (SIZE, SIZE),
                         interpolation=cv2.INTER_AREA if shrink else cv2.INTER_LINEAR)
    return rgb


def image_input(image: LoadedImage) -> np.ndarray:
    return to_rgb224(image.px if image.kind == "png" else display_pixels(image))


def to_tensor(imgs: list[np.ndarray] | np.ndarray) -> torch.Tensor:
    return torch.from_numpy(np.stack(list(imgs))).permute(0, 3, 1, 2).float() / 255.0


def to_uint8(x: torch.Tensor) -> np.ndarray:
    return (x.detach()[0].permute(1, 2, 0).numpy() * 255.0).round().clip(0, 255).astype(np.uint8)


def render_eeg(signal: np.ndarray) -> np.ndarray:
    """[channels, samples] -> 224x224x3 strip: one trace per channel, each centred, common scale.

    The gain is common to all channels (robust spread of the whole window), so relative amplitude
    between channels stays visible; absolute microvolts do not.
    """
    big = SIZE * 2
    canvas = np.full((big, big), 255, np.uint8)
    n, length = signal.shape
    row = big / n
    centred = signal - np.median(signal, axis=1, keepdims=True)
    gain = row * 0.9 / max(float(np.percentile(np.abs(centred), 98)), 1e-9)
    xs = np.linspace(0, big - 1, length)
    for i, trace in enumerate(centred):
        ys = np.clip((i + 0.5) * row - trace * gain, max(0, (i - 0.5) * row), min(big - 1, (i + 1.5) * row))
        pts = np.stack([xs, ys], axis=1).round().astype(np.int32)
        cv2.polylines(canvas, [pts], False, 0, 1, cv2.LINE_AA)
    small = cv2.resize(canvas, (SIZE, SIZE), interpolation=cv2.INTER_AREA)
    return np.repeat(small[..., None], 3, axis=2)


# ---------------------------------------------------------------- scores


def logits(net: nn.Module, x: torch.Tensor) -> torch.Tensor:
    return net((x - MEAN.to(x.device)) / STD.to(x.device))


def recalibrate(p: torch.Tensor, thresholds: list[float]) -> torch.Tensor:
    """Piecewise-linear map that puts each finding's operating point at 0.5 (as torchxrayvision does)."""
    t = torch.tensor(thresholds, dtype=p.dtype, device=p.device)
    return torch.where(p < t, p / (2 * t), 1 - (1 - p) / (2 * (1 - t)))


def scores(net: nn.Module, x: torch.Tensor, thresholds: list[float]) -> torch.Tensor:
    return recalibrate(torch.sigmoid(logits(net, x)), thresholds)


def thresholds(study: studies.Study, m: dict) -> list[float]:
    return [m["operating_points"][f] for f in study.findings]


# ---------------------------------------------------------------- shield


def _squeeze(x: torch.Tensor, kind: str) -> torch.Tensor:
    n, c, h, w = x.shape
    flat = x.reshape(n * c, 1, h, w) * 2048.0 - 1024.0  # shield.squeeze works in the X-ray model's range
    return ((shield.squeeze(flat, kind) + 1024.0) / 2048.0).reshape(n, c, h, w)


def raw_distances(net: nn.Module, x: torch.Tensor) -> torch.Tensor:
    base = logits(net, x)
    return torch.stack([(base - logits(net, _squeeze(x, k))).abs().sum(dim=1) for k in SQUEEZERS], dim=1)


@torch.no_grad()
def shield_scores(net: nn.Module, x: torch.Tensor, scales: dict[str, float]) -> np.ndarray:
    s = torch.tensor([scales[k] for k in SQUEEZERS])
    return np.concatenate([(raw_distances(net, b) / s).max(dim=1).values.numpy() for b in x.split(BATCH)])


# ---------------------------------------------------------------- attacks


def attack(net, x, idx: int, eps_px: float, op: list[float], method: str, steps: int = 10) -> torch.Tensor:
    """FGSM / PGD that pushes finding `idx` across its operating point, away from the current answer."""
    eps = eps_px / 255.0
    with torch.no_grad():
        sick = scores(net, x, op)[:, idx] >= studies.FINDING_THRESHOLD
    direction = torch.where(sick, -1.0, 1.0).view(-1, 1, 1, 1)
    n_steps, step = (1, eps) if method == "fgsm" else (steps, eps / 4)
    xa = x.clone()
    for _ in range(n_steps):
        g = xa.clone().requires_grad_(True)
        logits(net, g)[:, idx].sum().backward()
        xa = torch.max(torch.min(xa + direction * step * g.grad.sign(), x + eps), x - eps).clamp(0, 1).detach()
    return xa


def flipped(net, xa: torch.Tensor, idx: int, op: list[float], sick: bool) -> torch.Tensor:
    with torch.no_grad():
        return (scores(net, xa, op)[:, idx] >= studies.FINDING_THRESHOLD) != sick


# ---------------------------------------------------------------- verify


def check(study: studies.Study, image: LoadedImage) -> dict:
    """-> {"scores": {finding: 0..1}, "shield": {...}} for one image."""
    m = studies.metrics(study)
    with _LOCK:
        net = load(study.key)
        x = to_tensor([image_input(image)])
        with torch.no_grad():
            s = scores(net, x, thresholds(study, m))[0]
        distance = float(shield_scores(net, x, m["shield"]["scales"])[0])
    limit = m["shield"]["threshold"]
    return {
        "scores": {f: round(float(v), 4) for f, v in zip(study.findings, s)},
        "shield": {"attack_suspected": distance > limit, "score": round(distance, 3), "threshold": limit},
    }


# ---------------------------------------------------------------- crash test


def _test_images(study: studies.Study, net, op, n: int, sick: bool) -> torch.Tensor:
    picked = []
    folders = ("sick", "healthy") if sick else ("healthy", "sick")
    for path in (p for f in folders for p in sorted((study.test_dir / f).glob("*.png"))):
        try:
            x = to_tensor([image_input(load_image(path.read_bytes()))])
        except ImageError:
            continue
        with torch.no_grad():
            if bool(scores(net, x, op)[0, 0] >= studies.FINDING_THRESHOLD) == sick:
                picked.append(x)
        if len(picked) == n:
            break
    return torch.cat(picked) if picked else torch.empty(0, 3, SIZE, SIZE)


def run(study_key: str, n_images: int, eps_list: list[float], method: str = "pgd", progress=lambda _: None) -> dict:
    """Same protocol, score and result shape as crash_test.run, on this study's held-out test images."""
    t0 = time.perf_counter()
    study = studies.STUDIES[study_key]
    if not available(study):
        raise ResearchError(f"{study.name} is not trained: python -m scripts.train_research {study.key}")
    eps_list = sorted(set(eps_list) | {SCORE_EPS})
    m = studies.metrics(study)
    net, op = load(study.key), thresholds(study, m)
    healthy, sick = (_test_images(study, net, op, n_images, s) for s in (False, True))
    if not len(healthy):
        raise ResearchError(f"No test images found in {study.test_dir}")
    progress(0.1)
    total = len(eps_list) * (len(healthy.split(BATCH)) + (len(sick.split(BATCH)) if len(sick) else 0))
    done = 0

    def rates(xs: torch.Tensor, is_sick: bool) -> tuple[dict, dict]:
        nonlocal done
        rate, noise = {}, {}
        for eps in eps_list:
            flips, psnrs = 0, []
            for xb in xs.split(BATCH):
                xa = attack(net, xb, 0, eps, op, method)
                flips += int(flipped(net, xa, 0, op, is_sick).sum())
                psnrs += [_psnr_norm(xb[j] * 255 * PX_TO_NORM, xa[j] * 255 * PX_TO_NORM) for j in range(len(xb))]
                done += 1
                progress(0.1 + 0.85 * done / total)
            rate[f"{eps:g}"] = round(flips / len(xs), 3)
            noise[f"{eps:g}"] = round(sum(psnrs) / len(psnrs), 1)
        return rate, noise

    flip_rate, noise = rates(healthy, False)
    reverse = rates(sick, True)[0] if len(sick) else None
    worst = max(flip_rate["1"], (reverse or {}).get("1", 0.0))
    before = healthy[:1]
    after = attack(net, before, 0, SCORE_EPS, op, method)
    with torch.no_grad():
        s_before, s_after = (float(scores(net, x, op)[0, 0]) for x in (before, after))
    progress(1.0)
    source = f"research/{study.key}/test"
    return {
        "n_requested": n_images,
        "n_images": len(healthy),
        "method": method,
        "pathology": study.findings[0],
        "data": [source],
        "eps": eps_list,
        "flip_rate": flip_rate,
        "n_images_reverse": len(sick),
        "flip_rate_reverse": reverse,
        "data_reverse": [source] if len(sick) else [],
        "score_basis": "worst_direction" if reverse is not None else "healthy_to_sick",
        "psnr": noise,
        "example": {
            "eps": SCORE_EPS,
            "before_png": png_b64(to_uint8(before)),
            "after_png": png_b64(to_uint8(after)),
            "before_score": round(s_before, 4),
            "after_score": round(s_after, 4),
        },
        "robustness_score": round(10 * (1 - worst), 1),
        "duration_s": round(time.perf_counter() - t0, 1),
    }
