"""Ethereum transaction signers. Signing never submits a transaction."""
from typing import Protocol

from app.config import settings
from app.seal.keys import _hsm_lock, _hsm_session


class AnchorSigner(Protocol):
    address: str

    def sign_transaction(self, tx: dict) -> bytes: ...


class LocalAnchorSigner:
    def __init__(self, private_key: str):
        from eth_account import Account

        if settings.production:
            raise ValueError("Local anchor signing is development-only")
        self._account = Account.from_key(private_key)
        self.address = self._account.address

    def sign_transaction(self, tx: dict) -> bytes:
        return bytes(self._account.sign_transaction(tx).raw_transaction)


SECP256K1_OID = "1.3.132.0.10"


def generate_anchor_key(label: str) -> str:
    """Explicit provisioning only. Return the public checksummed owner address."""
    from pkcs11 import Attribute, KeyType
    from pkcs11.util.ec import encode_named_curve_parameters

    if not label.strip():
        raise ValueError("Missing anchor key label")
    with _hsm_lock:
        session = _hsm_session()
        if list(session.get_objects({Attribute.LABEL: label})):
            raise FileExistsError("Key label already in use")
        params = session.create_domain_parameters(
            KeyType.EC, {Attribute.EC_PARAMS: encode_named_curve_parameters(SECP256K1_OID)}, local=True)
        params.generate_keypair(store=True, label=label, private_template={
            Attribute.SENSITIVE: True, Attribute.EXTRACTABLE: False, Attribute.SIGN: True,
        })
    return HsmAnchorSigner(label).address


class HsmAnchorSigner:
    def __init__(self, label: str):
        from eth_keys import keys
        from pkcs11 import Attribute, KeyType, ObjectClass
        from pkcs11.util.ec import encode_named_curve_parameters

        with _hsm_lock:
            session = _hsm_session()
            public = session.get_key(object_class=ObjectClass.PUBLIC_KEY, key_type=KeyType.EC, label=label)
            private = session.get_key(object_class=ObjectClass.PRIVATE_KEY, key_type=KeyType.EC, label=label)
            if private[Attribute.EXTRACTABLE] or not private[Attribute.SENSITIVE]:
                raise ValueError("Anchor key must be sensitive and non-extractable")
            if public[Attribute.EC_PARAMS] != encode_named_curve_parameters(SECP256K1_OID):
                raise ValueError("Expected a secp256k1 key")
            point = bytes(public[Attribute.EC_POINT])
        if len(point) == 67 and point.startswith(b"\x04\x41"):
            point = point[2:]  # DER OCTET STRING wrapping an uncompressed SEC1 point
        if len(point) != 65 or point[0] != 4:
            raise ValueError("Unsupported anchor public key encoding")
        self._label = label
        self.address = keys.PublicKey(point[1:]).to_checksum_address()

    def sign_transaction(self, tx: dict) -> bytes:
        from eth_account import Account
        from eth_account._utils.legacy_transactions import (
            TypedTransaction, encode_transaction, serializable_unsigned_transaction_from_dict,
        )
        from eth_keys import keys
        from eth_keys.constants import SECPK1_N
        from pkcs11 import KeyType, Mechanism, ObjectClass

        unsigned = serializable_unsigned_transaction_from_dict({k: v for k, v in tx.items() if k != "from"})
        digest = unsigned.hash()
        with _hsm_lock:
            key = _hsm_session().get_key(object_class=ObjectClass.PRIVATE_KEY, key_type=KeyType.EC, label=self._label)
            signature = bytes(key.sign(digest, mechanism=Mechanism.ECDSA))
        if len(signature) != 64:
            raise ValueError("Expected raw PKCS#11 ECDSA signature")
        r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
        s = min(s, SECPK1_N - s)  # Ethereum low-s form before recovering y parity
        for parity in (0, 1):
            sig = keys.Signature(vrs=(parity, r, s))
            if sig.recover_public_key_from_msg_hash(digest).to_checksum_address() == self.address:
                v = parity if isinstance(unsigned, TypedTransaction) else 35 + 2 * tx["chainId"] + parity
                raw = encode_transaction(unsigned, (v, r, s))
                if Account.recover_transaction(raw) == self.address:
                    return raw
        raise ValueError("HSM signature does not match the anchor owner")


def configured_signer() -> AnchorSigner:
    if settings.anchor_key_label:
        return HsmAnchorSigner(settings.anchor_key_label)
    return LocalAnchorSigner(settings.anchor_private_key)
