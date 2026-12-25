from typing import Literal

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from starlette.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from app.audit import client_ip
from app.auth import read_scope
from app.db import get_session
from app.routers.common import read_upload
from app.verify.service import verify_upload

router = APIRouter(tags=["verify"])


@router.post("/verify")
async def verify(
    request: Request,
    file: UploadFile = File(...),
    study: Literal["chest_xray", "breast_ultrasound", "endoscopy", "eeg"] = Form("chest_xray"),
    session: Session = Depends(get_session),
    scope: str | None = Depends(read_scope),
):
    image = await read_upload(file)
    return await run_in_threadpool(verify_upload, session, image, ip=client_ip(request), scope=scope, study=study,
                                   actor=getattr(request.state, "actor", "anonymous"))
