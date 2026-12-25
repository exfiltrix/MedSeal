"""Build the stage kit in data/demo_kit and check every file against its expected verdict.

    .venv/bin/python -m scripts.make_demo_kit              # needs a device (create_demo_device), data and weights
    .venv/bin/python -m scripts.make_demo_kit --insider    # only a fresh pair for step 3b (each rehearsal uses one up)

Seals go into the real local database through the normal sealing code, so run it on the laptop that
will be on stage. Exit code 1 if any file does not give the verdict written next to it.
"""
import argparse
import shutil
import subprocess
import sys

from sqlalchemy import select

from app import db
from app.ai import studies
from app.config import BACKEND_DIR, settings
from app.imaging import load_image
from app.models import Device, Seal
from app.seal import ledger
from app.seal.service import seal_upload
from app.storage import read_sealed
from app.verify.service import verify_upload

KIT = settings.data_dir / "demo_kit"


def run(*args) -> None:
    subprocess.run([sys.executable, "-m", *map(str, args)], check=True, cwd=BACKEND_DIR, stdout=subprocess.DEVNULL)


def seal(session, device_id: int, source, name: str) -> int:
    row, _ = seal_upload(session, load_image(source.read_bytes()), device_id)
    (KIT / name).write_bytes(read_sealed(row.file_name))
    return row.id


def fake(name: str, out: str) -> None:
    run("scripts.tamper_demo", KIT / name)
    (KIT / name).with_name(f"{(KIT / name).stem}_tampered.png").rename(KIT / out)


def verdict(session, name: str, study: str = studies.CHEST_XRAY) -> dict:
    return verify_upload(session, load_image((KIT / name).read_bytes()), actor="demo-kit", study=study)


def xrays():
    return sorted((settings.data_dir / "nih" / "normal").glob("*.png"))


def insider_pair(session, device_id: int) -> str:
    """A sealed X-ray nobody has rewritten yet, plus its fake."""
    used = session.scalar(select(Seal.id).order_by(Seal.id.desc())) or 0
    for path in xrays()[20:]:
        image = load_image(path.read_bytes())
        row, _ = seal_upload(session, image, device_id)
        if row.id > used:
            (KIT / "3b_insider_original.png").write_bytes(read_sealed(row.file_name))
            fake("3b_insider_original.png", "3b_insider_fake.png")
            return (f"cd backend && .venv/bin/python -m scripts.rewrite_history_demo {row.id} "
                    "--image ../data/demo_kit/3b_insider_fake.png")
    raise SystemExit("No unsealed X-ray left in data/nih/normal")


def study_image(session, key: str):
    """The first held-out sick image the model reads confidently and its shield does not flag."""
    from app.ai import research

    s = studies.STUDIES[key]
    if not research.available(s):
        return None
    for path in sorted((s.test_dir / "sick").glob("*.png")):
        r = research.check(s, load_image(path.read_bytes()))
        if r["scores"][s.findings[0]] >= 0.7 and not r["shield"]["attack_suspected"]:
            return path
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--insider", action="store_true")
    args = ap.parse_args()
    db.init_engine()
    KIT.mkdir(parents=True, exist_ok=True)
    with db.SessionLocal() as session:
        device_id = session.scalar(select(Device.id).where(Device.revoked.is_(False)).order_by(Device.id))
        if device_id is None:
            raise SystemExit("No device yet: python -m scripts.create_demo_device")
        if ledger.broken_entries(session):
            raise SystemExit("The ledger is already broken (a 3b rehearsal?): use a clean database for the show")
        command = insider_pair(session, device_id)
        (KIT / "3b_command.txt").write_text(command + "\n")
        if args.insider:
            print("fresh pair for step 3b:\n" + command)
            return 0

        images = xrays()
        shutil.copy(images[7], KIT / "1_original.png")
        seal(session, device_id, images[7], "2_sealed.png")
        fake("2_sealed.png", "2_fake.png")
        shutil.copy(images[9], KIT / "2_never_sealed.png")
        run("scripts.attack_demo", images[11], "--eps", 2, "--method", "pgd", "--out", KIT)
        for kind in ("before", "attacked"):
            next(KIT.glob(f"*nih_*_{kind}.png"), KIT / f"{images[11].stem}_{kind}.png").rename(KIT / f"3_ai_{kind}.png")

        expected = [
            ("1_original.png", studies.CHEST_XRAY, "authentic", False),
            ("2_sealed.png", studies.CHEST_XRAY, "authentic", False),
            ("2_fake.png", studies.CHEST_XRAY, "tampered", None),
            ("2_never_sealed.png", studies.CHEST_XRAY, "unsigned", False),
            ("3_ai_before.png", studies.CHEST_XRAY, "unsigned", False),
            ("3_ai_attacked.png", studies.CHEST_XRAY, "unsigned", True),
            ("3b_insider_original.png", studies.CHEST_XRAY, "authentic", None),
            ("3b_insider_fake.png", studies.CHEST_XRAY, "tampered", None),
        ]
        for key in studies.STUDIES:
            path = study_image(session, key)
            if path is None:
                print(f"-- {key}: no trained model or no suitable image, skipped")
                continue
            seal(session, device_id, path, f"4_{key}.png")
            expected.append((f"4_{key}.png", key, "authentic", False))

        failed = 0
        for name, study, status, attack in expected:
            r = verdict(session, name, study)
            got = (r.get("shield") or {}).get("attack_suspected")
            ok = r["status"] == status and (attack is None or got is attack)
            failed += not ok
            reading = r.get("analysis") or {}
            found = ", ".join(f"{f['pathology']} {f['probability']:.0%}" for f in reading.get("findings", []))
            print(f"{'OK  ' if ok else 'FAIL'} {name:28} {r['status']:10} shield={got} {found}")
    print(f"\n{KIT}\nstep 3b: {command}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
