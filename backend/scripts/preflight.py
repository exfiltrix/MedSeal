"""Bounded checks against the local rehearsal only. No network downloads or real credentials."""
import io
import json
import os
import signal
import socket
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import httpx
from PIL import Image

from app.config import settings

STATE = settings.keys_dir.parent
WEB = os.environ["MEDSEAL_FRONTEND_URL"]
API = os.environ["MEDSEAL_BACKEND_URL"]
RPC = "http://127.0.0.1:8545"
step = "startup"


def check(ok, label):
    if not ok:
        raise RuntimeError(label)
    print(f"PASS {label}", flush=True)


def main():
    global step
    signal.signal(signal.SIGALRM, lambda *_: sys.exit("FAIL timeout"))
    signal.alarm(55)
    step = "local weights"
    weights = Path.home() / ".torchxrayvision/models_data"
    dense = weights / "nih-pc-chex-mimic_ch-google-openi-kaggle-densenet121-d121-tw-lr001-rot45-tr15-sc15-seed0-best.pt"
    check(all(p.is_file() and p.stat().st_size > 1_000_000 for p in
              (dense, settings.detective_weights)), step)
    step = "ports"
    for url in (WEB, API, RPC):
        parsed = urlparse(url)
        if parsed.hostname != "127.0.0.1":
            raise RuntimeError("loopback only")
        with socket.socket() as sock:
            sock.settimeout(1)
            if "--before-start" in sys.argv:
                sock.bind((parsed.hostname, parsed.port))
            else:
                sock.connect((parsed.hostname, parsed.port))
        check(True, f"port {parsed.port}")
    if "--before-start" in sys.argv:
        return
    with httpx.Client(timeout=12, trust_env=False, headers={"Origin": WEB}) as http:
        step = "database, migrations and trust root"
        check(http.get(API + "/health/ready").raise_for_status().json()["ok"], step)
        step = "local contract"
        addr = (STATE / "contract").read_text().strip()

        def rpc(method, params):
            return http.post(RPC, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).json()["result"]

        check(rpc("eth_chainId", []) == "0x7a69" and len(rpc("eth_getCode", [addr, "latest"])) > 2, step)
        step = "operator sign-in"
        person = json.loads((STATE / "accounts.json").read_text())["operator"]
        login = http.post(WEB + "/api/session/login", json=person).raise_for_status()
        check(login.json()["user"]["role"] == "operator", step)
        step = "seal and download"
        buf = io.BytesIO()
        Image.frombytes("L", (128, 128), os.urandom(128 * 128)).save(buf, "PNG")
        seal = http.post(WEB + "/api/seal", files={"file": ("test.png", buf.getvalue())}).raise_for_status().json()
        data = http.get(WEB + seal["download_url"]).raise_for_status().content
        check(data.startswith(b"\x89PNG"), step)
        step = "verify and confirm anchor"
        for _ in range(12):
            result = http.post(WEB + "/api/verify", files={"file": ("test.png", data)}).raise_for_status().json()
            if (result.get("blockchain") or {}).get("status") == "anchored":
                break
            time.sleep(1)
        check(result["status"] == "authentic" and result["seal_id"] == seal["seal_id"]
              and (result.get("blockchain") or {}).get("status") == "anchored", step)
        step = "AI shield and detective"
        image = (settings.data_dir / "samples/00027426_000.png").read_bytes()
        result = http.post(WEB + "/api/verify", files={"file": ("x.png", image)}).raise_for_status().json()
        check(result.get("shield") and (result["status"] != "unsigned" or result.get("detective")), step)
        http.post(WEB + "/api/session/logout").raise_for_status()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"FAIL {step} ({type(exc).__name__})")
