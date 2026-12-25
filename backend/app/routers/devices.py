from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.auth import hash_token, new_device_token, require_admin
from app.db import get_session
from app.models import Device, iso_utc, utcnow
from app.seal import keys

router = APIRouter(prefix="/devices", tags=["devices"])


class DeviceIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    hospital: str = Field(default="", max_length=300)


def device_json(d: Device) -> dict:
    return {
        "id": d.id,
        "name": d.name,
        "hospital": d.hospital,
        "public_key_hex": d.public_key_hex,
        "revoked": d.revoked,
        "created_at": iso_utc(d.created_at),
    }


@router.get("", dependencies=[Depends(require_admin)])
def list_devices(session: Session = Depends(get_session)):
    return [device_json(d) for d in session.scalars(select(Device).order_by(Device.id))]


@router.post("", status_code=201)
def create_device(body: DeviceIn, request: Request, session: Session = Depends(get_session),
                  actor: str = Depends(require_admin)):
    """Creates the device, its key pair and a bearer token.

    The token is returned ONLY in this response — only its sha256 is stored (token_hash).
    Whoever holds it can seal images as this device via POST /seal; keep it as secret as
    the private key itself (e.g. MEDSEAL_DEVICE_TOKEN in the gateway's own .env, never in
    a browser-exposed NEXT_PUBLIC_* variable).
    """
    try:
        keys.ensure_root_key()
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise HTTPException(503, "Root signing key is not configured") from exc
    device = Device(name=body.name, hospital=body.hospital, public_key_hex="", created_at=utcnow())
    session.add(device)
    session.flush()
    device.public_key_hex = keys.create_device_key(device.id)
    keys.certify_device(device)
    token = new_device_token()
    device.token_hash = hash_token(token)
    audit.log(session, "device_create", actor, target=f"device:{device.id}", result=device.name,
              ip=audit.client_ip(request))
    session.commit()
    return device_json(device) | {"token": token}


@router.post("/{device_id}/revoke")
def revoke_device(device_id: int, request: Request, session: Session = Depends(get_session),
                  actor: str = Depends(require_admin)):
    """Seals made by this device AFTER revoked_at verify as `forged` (reason: device_revoked).
    Seals made before it (e.g. the key was stolen just now, not at creation) stay authentic/tampered
    as normal, with a warning — see verify.service."""
    device = session.get(Device, device_id)
    if device is None:
        raise HTTPException(404, "Device not found")
    if not device.revoked:
        device.revoked = True
        # Full precision (not the whole-second utcnow() used for hashed ledger timestamps): revoked_at
        # is never part of a hash, and second-level rounding could otherwise tie with a seal's
        # created_at made moments earlier in the same test/request burst.
        device.revoked_at = datetime.now(timezone.utc)
    audit.log(session, "device_revoke", actor, target=f"device:{device.id}", result=device.name,
              ip=audit.client_ip(request))
    session.commit()
    return device_json(device)
