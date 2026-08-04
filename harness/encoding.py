"""Shared encoding/signing helpers for the multi-agent harness.

Pure library deps (eth_abi, eth_utils, eth_account) — no web3 RPC needed to
build or sign request objects, which keeps generators unit-testable offline.
"""

from eth_abi import encode
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import keccak

# Mirrors the on-chain enums (GatedLedger.sol / DualGate.sol).
ROLE = {"none": 0, "monitor": 1, "analyze": 2, "admin": 3, "report": 4}
ROLE_NAMES = {v: k for k, v in ROLE.items()}

PHASE = {"monitor": 0, "analyze": 1, "admin": 2, "report": 3}
PHASE_NAMES = {v: k for k, v in PHASE.items()}

# Gate 2 per-bin tolerance in basis points (threshold * NUM_BINS = allowance).
DEFAULT_THRESHOLD = 200
DEFAULT_BASELINE = [2500, 2500, 2500, 2500]


def compute_digest(agent, phase, nonce, content_hash):
    """Raw 32-byte digest: keccak256(abi.encode(agent, phase(uint8), nonce, contentHash)).

    `agent` is a hex address, `phase` an int in 0..3, `nonce` an int,
    `content_hash` a 0x-prefixed 32-byte hex string.
    """
    payload = encode(
        ["address", "uint8", "uint256", "bytes32"],
        [agent, phase, nonce, bytes.fromhex(content_hash[2:])],
    )
    return keccak(payload)


def sign_digest(private_key, digest):
    """Sign a raw 32-byte digest with the EIP-191 personal-message prefix.

    A 32-byte body is treated as already-hashed by encode_defunct, so
    signable_hash = keccak256("\\x19Ethereum Signed Message:\\n32" || digest),
    exactly matching MessageHashUtils.toEthSignedMessageHash on-chain.
    Returns the 65-byte 0x-prefixed signature.
    """
    account = Account.from_key(private_key)
    return "0x" + account.sign_message(encode_defunct(digest)).signature.hex()


def recover_signer(digest, signature):
    """Recover the EIP-191 signer of a raw digest (for offline tests only)."""
    return Account.recover_message(encode_defunct(digest), signature=signature)


def content_hash(text):
    """keccak256 of the UTF-8 text, as 0x-prefixed hex."""
    return "0x" + keccak(text=text).hex()
