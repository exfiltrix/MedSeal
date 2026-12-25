"""Entry points the verify flow uses to call the AI modules.

Both return None while the module is not available (torch not installed, shield not
calibrated / detective not trained, MEDSEAL_AI=0), and the API then returns `null` for that block.

run_detective -> {"probability": float 0..1, "experimental": bool}; Grad-CAM stays in the
                  training/evaluation module and is not part of the public verification contract.
run_shield    -> {"attack_suspected": bool, "score": float, "threshold": float}
"""
import logging
import threading

import numpy as np

from app.config import settings

log = logging.getLogger(__name__)
_AI_LOCK = threading.Lock()


def run_detective(px: np.ndarray) -> dict | None:
    if not settings.ai_enabled:
        return None
    try:
        from app.ai import detective
    except ImportError:
        return None
    if not settings.detective_weights.exists() or not settings.detective_metrics.exists():
        log.warning("detective is not trained: run python -m scripts.train_detective")
        return None
    try:
        with _AI_LOCK:
            result = detective.check(px)
        # Grad-CAM is useful for training evaluation, but exposing it in /verify implied a
        # second, validated forensic signal. Keep the API probability-only and experimental.
        result.pop("heatmap_png", None)
        return result
    except Exception:  # the seal verdict must not be lost because the AI block failed
        log.exception("detective failed")
        return None


def run_analysis(px: np.ndarray) -> dict | None:
    """Pathology scores for a trusted image (see app/ai/analysis.py); None if the model is unavailable."""
    if not settings.ai_enabled:
        return None
    try:
        from app.ai import analysis, model
    except ImportError:
        return None
    try:
        with _AI_LOCK:
            return analysis.read(model.predict(px))
    except Exception:  # the seal verdict must not be lost because the AI block failed
        log.exception("analysis failed")
        return None


def run_study(study: str, image) -> tuple[dict | None, dict | None]:
    """(shield, reading) of a non-X-ray study type (app/ai/studies.py); (None, None) while the AI is
    off or the model is not trained on this machine. The caller gates the reading on the seal."""
    if not settings.ai_enabled:
        return None, None
    try:
        from app.ai import analysis, research, studies
    except ImportError:
        return None, None
    s = studies.STUDIES[study]
    if not research.available(s):
        log.warning("%s is not trained: run python -m scripts.train_research %s", s.name, s.key)
        return None, None
    try:
        result = research.check(s, image)
        reading = analysis.read(result["scores"], s.specialty, s.urgent,
                                studies.FINDING_THRESHOLD, studies.HIGH_RISK_THRESHOLD)
        return result["shield"], reading | {"quality": studies.quality(s)}
    except Exception:  # the seal verdict must not be lost because the AI block failed
        log.exception("%s failed", s.key)
        return None, None


def run_shield(px: np.ndarray) -> dict | None:
    if not settings.ai_enabled:
        return None
    try:
        from app.ai import shield
    except ImportError:
        return None
    if not settings.shield_calibration.exists():
        log.warning("shield is not calibrated: run python -m scripts.calibrate_shield")
        return None
    try:
        with _AI_LOCK:
            return shield.check(px)
    except Exception:  # the seal verdict must not be lost because the AI block failed
        log.exception("shield failed")
        return None
