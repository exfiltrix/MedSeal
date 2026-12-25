"""Show the local demo sign-in, with a fresh one-time code (local accounts from backend/.env.e2e only).

    .venv/bin/python -m scripts.demo_login

A code works once: wait for the next one before signing in again.
"""
import sys
import time

import pyotp
from dotenv import dotenv_values

from app.config import BACKEND_DIR, settings


def main() -> int:
    env = dotenv_values(BACKEND_DIR / ".env.e2e")
    if settings.env == "production" or not env.get("MEDSEAL_E2E_TOTP_SECRET"):
        print("No local demo account here: create one with python -m scripts.create_user", file=sys.stderr)
        return 1
    if 30 - time.time() % 30 < 8:  # too little time left to type it
        time.sleep(30 - time.time() % 30 + 0.2)
    print(f"login:    {env['MEDSEAL_E2E_USER']}\npassword: {env['MEDSEAL_E2E_PASSWORD']}")
    print(f"code:     {pyotp.TOTP(env['MEDSEAL_E2E_TOTP_SECRET']).now()}  ({30 - int(time.time() % 30)} s left)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
