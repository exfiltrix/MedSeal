"""Prepare private, disposable operator and admin accounts for demo.sh only."""
import json
import secrets

from app import accounts, db
from app.automation.watcher import gateway_device
from app.config import settings


def prepare():
    state = settings.keys_dir.parent
    if (settings.production or settings.db_url != f"sqlite:///{state / 'rehearsal.db'}"
            or not (state / ".medseal-demo").exists() or (state / "rehearsal.db").exists()):
        raise SystemExit("FAIL expected an empty demo directory")
    db.init_engine()
    users = {}
    with db.SessionLocal() as session:
        gateway_device(session, "Demo")
        for role in ("operator", "doctor", "admin"):
            password = secrets.token_urlsafe(21)
            user, _ = accounts.create_user(session, username=role, role=role, password=password,
                                           hospital="Demo", must_change_password=False)
            users[role] = {"username": role, "password": password}
            if role == "admin":
                users[role]["totp_secret"] = accounts.mfa_secret(user)
        session.commit()
    with (state / "accounts.json").open("x") as f:
        json.dump(users, f, indent=2)


if __name__ == "__main__":
    prepare()
