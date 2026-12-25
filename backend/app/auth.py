"""Bearer-token auth for the write endpoints (P0-1).

Two kinds of token:
- the admin token (MEDSEAL_ADMIN_TOKEN) gates POST /devices and /devices/{id}/revoke;
- a per-device token (returned once by POST /devices, stored only as sha256) gates POST /seal
  and resolves *which* device is sealing — the client can no longer just pass a device_id.
"""
import hashlib
import hmac
import secrets
from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.config import settings
from app.db import get_session
from app.models import ClientAccount, Device, Seal


def _bearer(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Missing bearer token")
    return authorization.removeprefix("Bearer ").strip()


def _deny(session: Session, request: Request, who: str, status: int, message: str) -> HTTPException:
    """Failed credentials are audited (T11: brute force / stolen-token attempts show up)."""
    audit.log(session, "auth_failed", who, target=request.url.path, result=str(status), ip=audit.client_ip(request))
    session.commit()
    return HTTPException(status, message)


def _session_user(session: Session, request: Request, token: str, allow_password_change: bool = False):
    """(user, user_session) for a personal sign-in token, or None if it is not one (app/accounts.py).
    A live session still forced to change its password may only reach the password endpoint."""
    from app import accounts

    found = accounts.resolve(session, token)
    if found is None:
        return None
    user, _row = found
    if user.must_change_password and not allow_password_change:
        raise HTTPException(403, "Password change required")
    request.state.actor = f"user:{user.username}"
    return found


def require_admin(
    request: Request,
    authorization: str | None = Header(default=None),
    session: Session = Depends(get_session),
) -> str:
    """Admin: an admin's personal session (MFA-protected), or — development only, refused in
    production by app/hardening.py — the static MEDSEAL_ADMIN_TOKEN. -> the actor for the audit log."""
    try:
        token = _bearer(authorization)
    except HTTPException as e:
        raise _deny(session, request, "admin?", e.status_code, e.detail) from None
    # Compare bytes so a non-ASCII request cannot raise a TypeError and turn auth into a 500.
    if not settings.production and _token_matches(token, settings.admin_token):
        return "admin"
    found = _session_user(session, request, token)
    if found is not None:
        if found[0].role == "admin":
            return f"user:{found[0].username}"
        raise _deny(session, request, f"user:{found[0].username}", 403, "Admin role required")
    raise _deny(session, request, "admin?", 401, "Invalid admin token")


def require_auditor(
    request: Request,
    authorization: str | None = Header(default=None),
    session: Session = Depends(get_session),
) -> str:
    """Read-only oversight (audit log and its check): admin or auditor."""
    try:
        token = _bearer(authorization)
    except HTTPException as e:
        raise _deny(session, request, "auditor?", e.status_code, e.detail) from None
    if not settings.production and _token_matches(token, settings.admin_token):
        return "admin"
    found = _session_user(session, request, token)
    if found is not None and found[0].role in ("admin", "auditor"):
        return f"user:{found[0].username}"
    raise _deny(session, request, "auditor?", 403 if found else 401, "Auditor or admin role required")


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_device_token() -> str:
    return secrets.token_urlsafe(32)


def _token_matches(token: str, expected: str) -> bool:
    """Constant-time byte comparison. `expected` empty means 'not configured' and never matches."""
    return bool(expected) and hmac.compare_digest(token.encode(), expected.encode())


@dataclass(frozen=True)
class InboxAccess:
    actor: str
    hospital: str | None  # None is reserved for administrators
    upload_hospital: str | None


def require_doctor(
    request: Request,
    authorization: str | None = Header(default=None),
    session: Session = Depends(get_session),
) -> InboxAccess:
    """Authorize the doctor's cabinet: /inbox*, review and /automation*.

    The inbox holds real medical images (`result_json` carries the rendered preview), so it must
    never be readable anonymously. Accepts MEDSEAL_DOCTOR_TOKEN and the admin token; when neither is
    configured the request is refused (fail closed) exactly like require_admin.
    """
    try:
        token = _bearer(authorization)
    except HTTPException as e:
        raise _deny(session, request, "doctor?", e.status_code, e.detail) from None
    if not settings.production:
        if _token_matches(token, settings.admin_token):
            return InboxAccess("admin", None, None)
        if _token_matches(token, settings.doctor_token) and settings.gateway_hospital.strip():
            return InboxAccess("doctor", settings.gateway_hospital, settings.gateway_hospital)
    found = _session_user(session, request, token)
    if found is not None:
        user = found[0]
        if user.role == "admin":
            return InboxAccess(request.state.actor, None, user.hospital or None)
        if user.role == "doctor" and user.hospital and user.hospital.strip():
            return InboxAccess(request.state.actor, user.hospital, user.hospital)
        raise _deny(session, request, f"user:{found[0].username}", 403, "Doctor role required")
    raise _deny(session, request, "doctor?", 401, "Invalid doctor token")


def require_client(
    request: Request,
    org: str | None = None,
    authorization: str | None = Header(default=None),
    session: Session = Depends(get_session),
) -> str:
    """Authorize the client cabinet (/client/*) and return the hospital to scope every query by.

    A client token is minted for exactly one hospital (POST /clients, admin-only) and always
    resolves to that hospital, ignoring any ?org= a caller supplies — trusting client-controlled
    input for the scope would be the same horizontal-IDOR mistake require_seal_owner exists to
    prevent for sealed files. The admin token may inspect any organisation, but must name it.
    """
    try:
        token = _bearer(authorization)
    except HTTPException as e:
        raise _deny(session, request, "client?", e.status_code, e.detail) from None
    if not settings.production and _token_matches(token, settings.admin_token):
        if not org or not org.strip():
            raise HTTPException(400, "org is required when using the admin token")
        return org
    found = _session_user(session, request, token)
    if found is not None:
        user = found[0]
        if user.role == "client" and user.hospital.strip():
            return user.hospital  # always the account's own hospital, whatever ?org= says
        if user.role == "admin":
            if not org or not org.strip():
                raise HTTPException(400, "org is required for an admin")
            return org
        raise _deny(session, request, f"user:{user.username}", 403, "Client role required")
    account = session.scalar(select(ClientAccount).where(ClientAccount.token_hash == hash_token(token)))
    if account is None or not account.hospital.strip():
        raise _deny(session, request, "client?", 401, "Invalid client token")
    return account.hospital


def require_seal_owner(
    request: Request,
    seal_id: int,
    authorization: str | None = Header(default=None),
    session: Session = Depends(get_session),
) -> None:
    """Authorize reading one sealed file: the admin, or the device that actually produced it.

    Any-device-is-allowed would be a horizontal IDOR: a gateway from hospital B could walk
    /api/seal/{id}/file and download every image ever sealed by hospital A's scanners.
    """
    try:
        token = _bearer(authorization)
    except HTTPException as e:
        raise _deny(session, request, "device?", e.status_code, e.detail) from None
    if not settings.production and _token_matches(token, settings.admin_token):
        return
    device = session.scalar(select(Device).where(Device.token_hash == hash_token(token)))
    if device is None:
        found = _session_user(session, request, token)
        if found is not None and found[0].role == "admin":
            return
        if found and found[0].role == "operator" and found[0].hospital.strip():
            owned = session.scalar(select(Seal.id).join(Device).where(
                Seal.id == seal_id, Device.hospital == found[0].hospital))
            if owned is None:
                raise HTTPException(404, "Sealed file not found")
            return
        raise _deny(session, request, "device?", 401, "Invalid device or admin token")
    if device.revoked:
        raise HTTPException(403, "Device is revoked")
    row = session.get(Seal, seal_id)
    if row is None or row.device_id != device.id:
        raise _deny(session, request, f"device:{device.name}", 403, "This seal belongs to another device")


def require_device_or_admin(
    request: Request,
    authorization: str | None = Header(default=None),
    session: Session = Depends(get_session),
) -> Device | None:
    """Authorize read-only device artifacts with either the admin token or a device token."""
    try:
        token = _bearer(authorization)
    except HTTPException as e:
        raise _deny(session, request, "device?", e.status_code, e.detail) from None
    if not settings.production and _token_matches(token, settings.admin_token):
        return None
    device = session.scalar(select(Device).where(Device.token_hash == hash_token(token)))
    if device is None:
        found = _session_user(session, request, token)
        if found is not None and found[0].role == "admin":
            return None
        raise _deny(session, request, "device?", 401, "Invalid device or admin token")
    if device.revoked:
        raise HTTPException(403, "Device is revoked")
    return device


def require_device(
    request: Request,
    authorization: str | None = Header(default=None),
    session: Session = Depends(get_session),
) -> Device:
    """Resolves the device from its bearer token. Never trust a client-supplied device_id."""
    try:
        token = _bearer(authorization)
    except HTTPException as e:
        raise _deny(session, request, "device?", e.status_code, e.detail) from None
    device = session.scalar(select(Device).where(Device.token_hash == hash_token(token)))
    if device is None:
        found = _session_user(session, request, token)
        if not found:
            raise _deny(session, request, "device?", 401, "Invalid device token")
        user = found[0]
        if user.role not in ("operator", "admin") or not user.hospital.strip():
            raise _deny(session, request, request.state.actor, 403, "Operator with hospital required")
        from app.seal.keys import device_certificate_valid

        active = select(Device).where(Device.hospital == user.hospital, Device.revoked.is_(False))
        device = next((d for d in session.scalars(active.order_by(Device.id)) if device_certificate_valid(d)), None)
        if device is None:
            raise HTTPException(409, "No active certified device for this hospital")
    if device.revoked:
        raise _deny(session, request, f"device:{device.name}", 403, "Device is revoked")
    return device


def read_scope(request: Request, authorization: str | None = Header(default=None),
               session: Session = Depends(get_session)) -> str | None:
    """Optional personal session for otherwise public resources. Empty means public only."""
    if not authorization:
        return ""
    token = _bearer(authorization)
    if not settings.production and _token_matches(token, settings.admin_token):
        return None
    found = _session_user(session, request, token)
    if not found:
        return ""
    user = found[0]
    if user.role == "admin":
        return None
    return user.hospital if user.hospital.strip() else ""
