"""DICOMweb Store Instances, binary Part 10 profile. A gateway token determines the hospital."""
import logging
import re

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from python_multipart.multipart import parse_options_header
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app import audit, storage
from app.auth import require_device_or_admin
from app.automation import inbox
from app.config import settings
from app.db import get_session
from app.imaging import ImageError, load_image
from app.models import Device, InboxItem
from app.seal.keys import device_certificate_valid
from app.seal.service import SealError, seal_upload

router = APIRouter(prefix="/dicom-web", tags=["DICOMweb"])
MAX_INSTANCES = 50
log = logging.getLogger(__name__)


def _parts(body: bytes, boundary: bytes):
    # Reject excessive parts and incomplete framing before processing any instance.
    chunks = (b"\r\n" + body).split(b"\r\n--" + boundary, MAX_INSTANCES + 2)
    if len(chunks) > MAX_INSTANCES + 2:
        raise HTTPException(413, "Too many instances")
    if len(chunks) < 3 or chunks[0].strip() or chunks[-1].strip() != b"--":
        raise HTTPException(400, "Incomplete multipart body")
    for chunk in chunks[1:-1]:
        head, sep, data = chunk.partition(b"\r\n\r\n")
        if not sep or len(head) > 8192 or not head.startswith(b"\r\n"):
            raise HTTPException(400, "Invalid part headers")
        content = [line.partition(b":")[2].strip().split(b";")[0].lower() for line in head.split(b"\r\n")
                   if line.lower().startswith(b"content-type:")]
        if content != [b"application/dicom"]:
            raise HTTPException(415, "Expected application/dicom")
        yield data


def _store(session: Session, device: Device, body: bytes, boundary: bytes, study: str | None, ip: str):
    ok, failed = [], []
    actor, device_id = f"device:{device.name}", device.id
    for data in list(_parts(body, boundary)):
        ref = {}
        try:
            image = load_image(data)
            ds = image.dataset
            if ds is None or not all(getattr(ds, key, None) and getattr(ds, key).is_valid for key in
                                     ("SOPClassUID", "SOPInstanceUID", "StudyInstanceUID", "SeriesInstanceUID")):
                raise ValueError("Missing DICOM UIDs")
            ref = {"00081150": {"vr": "UI", "Value": [str(ds.SOPClassUID)]},
                   "00081155": {"vr": "UI", "Value": [image.uid]}}
            if study and ds.StudyInstanceUID != study:
                raise ValueError("Study mismatch")
            session.refresh(device)
            if device.revoked or not device_certificate_valid(device):
                raise HTTPException(403, "Inactive gateway")
            row, _ = seal_upload(session, image, device.id)
            if row.uid != image.uid:
                raise ValueError("Different instance")
            name = f"stow-{row.id}.dcm"
            exists = session.scalar(select(InboxItem.id).where(
                InboxItem.hospital == device.hospital, InboxItem.source == "stow",
                InboxItem.file_name == name, InboxItem.state == "done"))
            if exists is None:
                sealed = storage.read_sealed(row.file_name)
                if not sealed:
                    raise HTTPException(503, "Storage unavailable")
                inbox.process(session, sealed, name, "stow", hospital=device.hospital, actor=actor, ip=ip)
            audit.log(session, "stow", actor, target=f"seal:{row.id}", result="stored", ip=ip)
            ok.append(ref)
        except (ImageError, SealError, ValueError, IntegrityError) as e:
            session.rollback()
            # Tell the operator why, but never copy file content or an instance UID into the log.
            reason = f"{e.status} seal conflict" if isinstance(e, SealError) else (
                "unsupported image" if isinstance(e, ImageError) else "invalid instance")
            log.warning("STOW instance rejected for device %d: %s", device_id, reason)
            failed.append(ref | {"00081197": {"vr": "US", "Value": [0xC000]}})
            audit.log(session, "stow", actor, result=f"rejected: {reason}", ip=ip)
        session.commit()
    result = {"00081199": {"vr": "SQ", "Value": ok}}
    if failed:
        result["00081198"] = {"vr": "SQ", "Value": failed}
    return JSONResponse(result, status_code=200 if not failed else 202 if ok else 409,
                        media_type="application/dicom+json")


@router.post("/studies")
@router.post("/studies/{study}")
async def store_instances(request: Request, study: str | None = None,
                          device: Device | None = Depends(require_device_or_admin),
                          session: Session = Depends(get_session)):
    if device is None or not device.hospital.strip() or not device_certificate_valid(device):
        raise HTTPException(403, "Certified hospital gateway required")
    mime, options = parse_options_header(request.headers.get("content-type", ""))
    boundary = options.get(b"boundary", b"")
    if (mime.lower() != b"multipart/related" or options.get(b"type", b"application/dicom") != b"application/dicom"
            or not re.fullmatch(rb"[ -~]{1,128}", boundary)):
        raise HTTPException(415, "Expected DICOM multipart/related")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > settings.max_upload_bytes:
            raise HTTPException(413, "Store request too large")
        body.extend(chunk)
    return await run_in_threadpool(_store, session, device, bytes(body), boundary, study, audit.client_ip(request))
