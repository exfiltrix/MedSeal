"""Folder automation: nobody presses a button.

    data/watch/scanner/    the X-ray machine drops images here -> sealed by the gateway device
                           and handed on to incoming/ (as a hospital PACS would receive them)
    data/watch/incoming/   images arriving at the doctor (own scanner or another clinic)
                           -> verified automatically -> doctor's inbox, most urgent first

Processed files move to <folder>/processed/, unreadable ones to <folder>/failed/.
A background thread polls both folders every couple of seconds (no extra dependency).
"""
import logging
import os
import stat
import uuid
from contextlib import contextmanager
import threading
import time
from pathlib import Path

from sqlalchemy import select

from app import audit, db, storage
from app.automation import inbox
from app.automation.public_check import token_for
from app.config import settings
from app.imaging import load_image
from app.models import Device
from app.seal import keys
from app.seal.service import seal_upload

log = logging.getLogger(__name__)
IMAGE_SUFFIXES = {".png", ".dcm"}
SETTLE_S = 1.0  # a file younger than this may still be being written

_states: dict[tuple[Path, str], dict] = {}
_running = False
_stop = threading.Event()
_run_lock = threading.Lock()
_device_lock = threading.Lock()


def hospitals() -> dict[str, str]:
    if settings.watch_hospitals:
        return {org: name for name, org in settings.watch_hospitals.items()}
    if settings.production:
        return {}
    return {settings.gateway_hospital: ""} if settings.gateway_hospital.strip() else {}


def _root(org: str) -> Path:
    return settings.watch_dir / hospitals()[org]


def _state(org: str) -> dict:
    return _states.setdefault((_root(org), org), {
        "sealed": 0, "verified": 0, "failed": 0, "last_event": None,
        "last_pass_at": None, "last_error": None, "passes": 0,
    })


def scanner_dir() -> Path:
    return settings.watch_dir / "scanner"


def incoming_dir() -> Path:
    return settings.watch_dir / "incoming"


def gateway_device(session, org: str) -> Device:
    with _device_lock:
        devices = select(Device).where(Device.name == settings.gateway_name, Device.hospital == org)
        device = session.scalar(devices.order_by(Device.revoked, Device.id))
        if device is not None and (device.revoked or not keys.device_certificate_valid(device)):
            raise ValueError("Gateway unavailable")
        if device is None:
            if settings.production:
                raise ValueError("Register the gateway first")
            keys.ensure_root_key()
            device = Device(name=settings.gateway_name, hospital=org, public_key_hex="")
            session.add(device)
            session.flush()
            device.public_key_hex = keys.create_device_key(device.id)
            keys.certify_device(device)
            session.commit()
        return device


@contextmanager
def _directory(path: Path):
    """Resolve every untrusted component relative to its pinned parent, including archive folders."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    root = settings.watch_dir
    parts = path.relative_to(root).parts
    if ".." in parts:
        raise ValueError("Invalid folder")
    root.mkdir(parents=True, exist_ok=True)
    fd = os.open(root, flags)
    try:
        for name in parts:
            try:
                os.mkdir(name, mode=0o700, dir_fd=fd)
            except FileExistsError:
                pass
            child = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _ready_files(folder: Path):
    with _directory(folder) as fd:
        for name in sorted(os.listdir(fd)):
            if name.startswith(".") or Path(name).suffix.lower() not in IMAGE_SUFFIXES:
                continue
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and time.time() - info.st_mtime >= SETTLE_S:
                yield folder / name


def _read(path: Path) -> bytes:
    with _directory(path.parent) as parent:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("Not a regular file")
            data = f.read(settings.max_upload_bytes + 1)
            if len(data) > settings.max_upload_bytes:
                raise ValueError("Image too large")
            return data


def _deliver(path: Path, data: bytes) -> None:
    with _directory(path.parent) as fd:
        # O_EXCL refuses existing files and symbolic links. No overwrite of a queued scan.
        out = os.open(path.name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=fd)
        with os.fdopen(out, "wb") as f:
            f.write(data)


def _move(path: Path, sub: str) -> None:
    with _directory(path.parent) as src, _directory(path.parent / sub) as dst:
        name = path.name
        try:
            os.stat(name, dir_fd=dst, follow_symlinks=False)
            name = f"{path.stem}_{uuid.uuid4().hex}{path.suffix}"
        except FileNotFoundError:
            pass
        os.rename(path.name, name, src_dir_fd=src, dst_dir_fd=dst)


def _process(org: str, scan: bool) -> int:
    state = _state(org)
    key = "sealed" if scan else "verified"
    root = _root(org)
    done = 0
    for path in _ready_files(root / ("scanner" if scan else "incoming")):
        try:
            data = _read(path)
            with db.SessionLocal() as session:
                if scan:
                    image = load_image(data)
                    device = gateway_device(session, org)
                    row, _ = seal_upload(session, image, device.id)
                    audit.log(session, "seal", f"device:{device.name}", target=f"seal:{row.id}",
                              result="sealed", ip="folder")
                    token_for(session, row.id)
                    session.commit()
                    _deliver(root / "incoming" / (path.stem + Path(row.file_name).suffix),
                             storage.read_sealed(row.file_name))
                else:
                    inbox.process(session, data, path.name, source="folder", hospital=org)
            _move(path, "processed")
            state[key] += 1
            done += 1
            event = "sealed" if scan else "checked"
        except Exception as exc:
            state["failed"] += 1
            event = "failed"
            log.warning("Folder operation failed (%s)", type(exc).__name__)
            try:
                _move(path, "failed")
            except OSError:
                pass
        state["last_event"] = {"at": time.strftime("%Y-%m-%dT%H:%M:%S"), "text": f"{event} {path.name}"}
    return done


def seal_new_scans(org: str | None = None) -> int:
    return _process(org or settings.gateway_hospital, True)


def verify_incoming(org: str | None = None) -> int:
    return _process(org or settings.gateway_hospital, False)


def run_once(hospital: str | None = None) -> tuple[int, int]:
    import fcntl

    sealed = verified = 0
    with _run_lock:
        for org in hospitals():
            if hospital is not None and hospital != org:
                continue
            state = _state(org)
            state["passes"] += 1
            state["last_pass_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
            try:
                with _directory(_root(org)) as fd:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                    args = (org,) if settings.watch_hospitals else ()
                    sealed += seal_new_scans(*args)
                    verified += verify_incoming(*args)
                state["last_error"] = None
            except OSError:
                state["last_error"] = "Folder unavailable"
            except Exception as exc:
                state["last_error"] = type(exc).__name__ if settings.production else str(exc)[:200]
                raise
    return sealed, verified


def _loop() -> None:
    while not _stop.is_set():
        try:
            run_once()
        except Exception:  # keep watching even if one pass fails (run_once already logged it)
            pass
        _stop.wait(settings.watch_interval_s)


def start() -> None:
    global _running
    _stop.clear()
    threading.Thread(target=_loop, name="medseal-watcher", daemon=True).start()
    _running = True


def stop() -> None:
    global _running
    _stop.set()
    _running = False


def status(hospital: str | None = None) -> dict:
    org = hospital or next(iter(hospitals()), None)
    if not org:
        return {"watching": False}
    return {
        "watching": _running,
        "scanner_dir": str(_root(org) / "scanner"),
        "incoming_dir": str(_root(org) / "incoming"),
        "interval_s": settings.watch_interval_s,
        "gateway": settings.gateway_name,
        **_state(org),
    }
