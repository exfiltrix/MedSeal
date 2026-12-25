"""Talking to the MedSealAnchor contract (contracts/contracts/MedSealAnchor.sol).

Web3Chain: any EVM network over JSON-RPC — a local Hardhat node for the offline demo, Sepolia
for the jury. MemoryChain: same rules in memory, for tests only.
The anchoring key is used here only to sign transactions; it is never logged or returned.
"""
import threading
import time
from dataclasses import dataclass
from typing import Protocol

from app.anchor.signers import AnchorSigner, configured_signer
from app.config import settings

# Only what the backend calls. Full ABI: contracts/artifacts/ after `npx hardhat compile`.
ABI = [
    {"type": "function", "name": "anchor", "stateMutability": "nonpayable",
     "inputs": [{"name": "root", "type": "bytes32"}, {"name": "count", "type": "uint32"}],
     "outputs": [{"name": "id", "type": "uint256"}]},
    {"type": "function", "name": "anchors", "stateMutability": "view",
     "inputs": [{"name": "", "type": "uint256"}],
     "outputs": [{"name": "root", "type": "bytes32"}, {"name": "time", "type": "uint64"},
                 {"name": "count", "type": "uint32"}]},
    {"type": "function", "name": "anchored", "stateMutability": "view",
     "inputs": [{"name": "", "type": "bytes32"}], "outputs": [{"name": "", "type": "bool"}]},
    {"type": "function", "name": "owner", "stateMutability": "view",
     "inputs": [], "outputs": [{"name": "", "type": "address"}]},
    {"type": "function", "name": "total", "stateMutability": "view",
     "inputs": [], "outputs": [{"name": "", "type": "uint256"}]},
    {"type": "event", "name": "Anchored", "anonymous": False,
     "inputs": [{"name": "id", "type": "uint256", "indexed": True},
                {"name": "root", "type": "bytes32", "indexed": False},
                {"name": "count", "type": "uint32", "indexed": False}]},
]


class ChainError(Exception):
    """Network down, not enough gas, wrong key... Seals keep working; anchoring retries later."""


class ChainRejected(ChainError):
    """Final: this signed transaction can never anchor its batch. Safe to build a new one."""


@dataclass
class AnchorTx:
    tx_hash: str
    block_number: int
    onchain_index: int


@dataclass
class OnchainAnchor:
    root: bytes
    time: int  # unix seconds, block timestamp
    count: int


class Chain(Protocol):
    chain_id: int

    def prepare(self, root: bytes, count: int) -> bytes: ...

    def anchor(self, root: bytes, count: int, raw: bytes) -> AnchorTx: ...

    def get_anchor(self, index: int) -> OnchainAnchor: ...

    def total(self) -> int: ...


class Web3Chain:
    def __init__(self, rpc_url: str, contract_address: str, signer: AnchorSigner, chain_id: int = 0,
                 confirmations: int = 1, timeout_s: float = 180):
        from web3 import Web3  # imported lazily: the backend runs without web3 when anchoring is off

        self._w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 10}))
        self._contract = self._w3.eth.contract(address=Web3.to_checksum_address(contract_address), abi=ABI)
        self._account = signer
        self._expected_chain_id = chain_id
        self._chain_id: int | None = None
        self._confirmations = max(1, confirmations)
        self._timeout_s = timeout_s
        self._cache: dict[int, OnchainAnchor] = {}  # on-chain anchors never change, so caching is safe

    @property
    def chain_id(self) -> int:
        if self._chain_id is None:
            try:
                actual = self._w3.eth.chain_id
            except Exception as e:
                raise ChainError(f"RPC unreachable: {type(e).__name__}") from e
            if self._expected_chain_id and actual != self._expected_chain_id:
                raise ChainError(f"RPC is chain {actual}, CHAIN_ID says {self._expected_chain_id}")
            self._chain_id = actual
        return self._chain_id

    def prepare(self, root: bytes, count: int) -> bytes:
        chain_id = self.chain_id
        try:
            if self._contract.functions.owner().call() != self._account.address:
                raise ChainError("Anchor signer is not the owner of the contract")
            if self._contract.functions.anchored(root).call():
                raise ChainError("root already anchored")
            tx = self._contract.functions.anchor(root, count).build_transaction({
                "from": self._account.address,
                "nonce": self._w3.eth.get_transaction_count(self._account.address, "pending"),
                "chainId": chain_id,
            })
            return self._account.sign_transaction(tx)
        except ChainError:
            raise
        except Exception as e:
            raise ChainError(f"transaction preparation failed: {type(e).__name__}") from None

    def anchor(self, root: bytes, count: int, raw: bytes) -> AnchorTx:
        from web3.exceptions import TransactionNotFound

        tx_hash = self._w3.keccak(raw)
        try:
            try:
                self._w3.eth.get_transaction(tx_hash)
            except TransactionNotFound:
                self._refuse_if_nonce_spent(root, raw)
                # A retry uses exactly the same signed bytes, nonce and transaction hash.
                self._w3.eth.send_raw_transaction(raw)
            receipt = self._w3.eth.wait_for_transaction_receipt(tx_hash, timeout=self._timeout_s)
            self._wait_confirmations(receipt["blockNumber"])
            settled = self._w3.eth.get_transaction_receipt(tx_hash)
            if settled["blockHash"] != receipt["blockHash"]:
                raise ChainError("block reorganisation, will retry")
            if receipt["status"] != 1:
                raise ChainRejected("anchor transaction reverted")
            events = self._contract.events.Anchored().process_receipt(receipt)
        except ChainError:
            raise
        except Exception as e:
            raise ChainError(f"anchoring failed: {type(e).__name__}") from None
        if len(events) != 1 or events[0]["address"] != self._contract.address or (
            bytes(events[0]["args"]["root"]), events[0]["args"]["count"]
        ) != (root, count):
            raise ChainError("unexpected anchor receipt")
        return AnchorTx(tx_hash="0x" + bytes(tx_hash).hex().removeprefix("0x"),
                        block_number=receipt["blockNumber"], onchain_index=int(events[0]["args"]["id"]))

    def _refuse_if_nonce_spent(self, root: bytes, raw: bytes) -> None:
        """Our transaction is unknown to the node. If another confirmed one used its nonce, it can
        never be mined; if the root is on-chain anyway, keep the record for a person to reconcile."""
        settled_block = max(0, self._w3.eth.block_number - self._confirmations + 1)
        if self._w3.eth.get_transaction_count(self._account.address, settled_block) <= transaction_nonce(raw):
            return
        if self._contract.functions.anchored(root).call():
            raise ChainError("root is on-chain but its transaction is unknown to this node")
        raise ChainRejected("nonce was used by another transaction")

    def _wait_confirmations(self, block: int) -> None:
        deadline = time.monotonic() + self._timeout_s
        while self._w3.eth.block_number - block + 1 < self._confirmations:
            if time.monotonic() > deadline:
                raise ChainError("timed out waiting for confirmations")
            time.sleep(2)

    def get_anchor(self, index: int) -> OnchainAnchor:
        if index in self._cache:
            return self._cache[index]
        try:
            root, t, count = self._contract.functions.anchors(index).call()
        except Exception as e:
            raise ChainError(f"cannot read anchor {index}: {type(e).__name__}") from e
        self._cache[index] = OnchainAnchor(root=bytes(root), time=int(t), count=int(count))
        return self._cache[index]

    def total(self) -> int:
        try:
            return int(self._contract.functions.total().call())
        except Exception as e:
            raise ChainError(f"cannot read total: {type(e).__name__}") from e


def transaction_nonce(raw: bytes) -> int:
    from eth_account.typed_transactions import TypedTransaction
    from hexbytes import HexBytes

    if raw[0] <= 0x7F:  # EIP-2718 envelope; a legacy transaction is a bare RLP list (>= 0xc0)
        return int(TypedTransaction.from_bytes(HexBytes(raw)).as_dict()["nonce"])
    import rlp

    return int.from_bytes(rlp.decode(raw)[0], "big")


class MemoryChain:
    """In-memory stand-in with the contract's rules (append-only, no duplicate roots). Tests only."""

    def __init__(self, chain_id: int = 31337):
        self.chain_id = chain_id
        self.anchors: list[OnchainAnchor] = []
        self.online = True

    def prepare(self, root: bytes, count: int) -> bytes:
        return root

    def anchor(self, root: bytes, count: int, raw: bytes = b"") -> AnchorTx:
        if not self.online:
            raise ChainError("RPC unreachable")
        for n, a in enumerate(self.anchors):
            if a.root == root:
                if raw == root and count == a.count:
                    return AnchorTx(tx_hash="0x" + f"{n:064x}", block_number=100 + n, onchain_index=n)
                raise ChainError("root already anchored")
        self.anchors.append(OnchainAnchor(root=root, time=int(time.time()), count=count))
        n = len(self.anchors) - 1
        return AnchorTx(tx_hash="0x" + f"{n:064x}", block_number=100 + n, onchain_index=n)

    def get_anchor(self, index: int) -> OnchainAnchor:
        if not self.online:
            raise ChainError("RPC unreachable")
        if index >= len(self.anchors):
            raise ChainError(f"no anchor {index}")
        return self.anchors[index]

    def total(self) -> int:
        if not self.online:
            raise ChainError("RPC unreachable")
        return len(self.anchors)


_lock = threading.Lock()
_chain: Chain | None = None
_override: Chain | None = None


def configured() -> bool:
    return bool(settings.rpc_url and settings.contract_address and (settings.anchor_key_label or settings.anchor_private_key))


def get_chain() -> Chain | None:
    """The configured chain, or None when anchoring is off (no RPC_URL / CONTRACT_ADDRESS / key)."""
    global _chain
    if _override is not None:
        return _override
    if not configured():
        return None
    with _lock:
        if _chain is None:
            _chain = Web3Chain(settings.rpc_url, settings.contract_address, configured_signer(),
                               settings.chain_id, settings.anchor_confirmations)
        return _chain


def set_chain(chain: Chain | None) -> None:
    """Tests: use this chain instead of the configured one (None = back to settings)."""
    global _override, _chain
    _override, _chain = chain, None


def tx_url(tx_hash: str) -> str | None:
    return f"{settings.explorer_url}/tx/{tx_hash}" if settings.explorer_url else None
