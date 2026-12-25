"""Measure shield false alerts on unmodified, full-resolution RSNA challenge DICOM files.

Use the adjudicated 2018 ZIP from RSNA. No extraction, identifiers, uploads or recalibration.
See docs/ARCHITECTURE.md for provenance, attribution and limitations.
"""
import argparse
import json
import random
import zipfile
from collections import Counter

from app.ai import shield
from app.imaging import display_pixels, load_image


def evaluate(archive, count: int, seed: int):
    sizes = Counter()
    flagged = 0
    with zipfile.ZipFile(archive) as z:
        files = sorted((item for item in z.infolist() if item.filename.lower().endswith(".dcm")),
                       key=lambda item: item.filename)
        if not 0 < count <= len(files):
            raise ValueError("Sample size out of range")
        for i, item in enumerate(random.Random(seed).sample(files, count), start=1):
            if item.file_size > 50 * 1024 * 1024:
                raise ValueError("Oversized DICOM")
            pixels = display_pixels(load_image(z.read(item)))
            sizes[str(pixels.shape)] += 1
            flagged += int(shield.check(pixels)["attack_suspected"])
            if i % 50 == 0:
                print(f"{i}/{count}", flush=True)
    config = shield.calibration()
    return {"version": config["version"], "threshold": config["threshold"], "population": len(files),
            "seed": seed, "shapes": sizes, "n": count, "alerts": flagged, "rate": flagged / count}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    parser.add_argument("--count", type=int, default=500)
    parser.add_argument("--seed", type=int, default=20261225)
    args = parser.parse_args()
    print(json.dumps(evaluate(args.archive, args.count, args.seed)))
