"""Patient binding: keyed hashes of the patient's ID, name and birth date (never the values)."""
import hashlib
import hmac
import json
import unicodedata

from app.config import settings
from app.imaging import LoadedImage, patient_reference
from app.models import Seal


def _normal(value: str) -> str:
    """DICOM writes 'IVANOV^IVAN', another system 'Ivanov Ivan': the same person."""
    text = unicodedata.normalize("NFKC", value).replace("^", " ").replace("=", " ")
    return " ".join(text.casefold().split())


def _ref(field: str, value: str | None) -> str:
    text = _normal(value or "")
    if not text or not settings.patient_salt:
        return ""
    # The field name is part of the message, so a hash of one field never matches another field.
    return hmac.new(settings.patient_salt.encode(), f"{field}\0{text}".encode(), hashlib.sha256).hexdigest()


def extra_refs(image: LoadedImage) -> dict[str, str]:
    """Fields added by sig_version 3. The ID keeps its own column and v2 format."""
    refs = {"name": _ref("name", image.patient_name), "birth": _ref("birth", image.patient_birth)}
    return {k: v for k, v in refs.items() if v}


def refs_to_json(refs: dict[str, str]) -> str:
    return json.dumps(refs, sort_keys=True, separators=(",", ":"))


def check(image: LoadedImage, row: Seal) -> str:
    """matched: every field on both sides agrees. mismatch: a field present on both sides differs.
    not_available: nothing to compare, or one side has a field the other lacks (a removed ID, a
    name on a seal older than v3), so the patient is not confirmed."""
    version = row.sig_version or 1
    if version < 2 or not settings.patient_salt:
        return "not_available"
    sealed = {"id": row.patient_ref} if row.patient_ref else {}
    if version >= 3:
        sealed.update(json.loads(row.patient_refs or "{}"))
    current = extra_refs(image)
    if image.patient_id:
        current["id"] = patient_reference(image.patient_id)
    if any(sealed[k] != current[k] for k in sealed.keys() & current.keys()):
        return "mismatch"
    return "matched" if sealed and sealed.keys() == current.keys() else "not_available"
