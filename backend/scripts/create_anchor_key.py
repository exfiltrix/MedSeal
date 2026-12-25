"""Provision a non-exportable secp256k1 key on the configured token. Never broadcasts."""
from app.anchor.signers import generate_anchor_key
from app.config import settings

if __name__ == "__main__":
    print("Public owner address", generate_anchor_key(settings.anchor_key_label))
