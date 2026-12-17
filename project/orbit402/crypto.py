"""Cryptographic helpers for base64url JSON encoding and MPP Session Ed25519 vouchers."""

from __future__ import annotations

import base64
import json
from typing import Any

from stellar_sdk import Keypair
from stellar_sdk.exceptions import BadSignatureError

VOUCHER_DOMAIN = "ORBIT402-MPP-VOUCHER-V1"


def b64url_encode_json(payload: dict[str, Any]) -> str:
    """Encode a JSON object as compact URL-safe base64 without padding."""
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64url_decode_json(token: str) -> dict[str, Any]:
    """Decode a URL-safe (or standard) base64 JSON object."""
    padded = token.strip()
    rem = len(padded) % 4
    if rem:
        padded += "=" * (4 - rem)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        obj = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Invalid base64 JSON payload: {exc}") from exc
    if not isinstance(obj, dict):
        raise ValueError("Decoded payload must be a JSON object")
    return obj


def canonical_voucher_bytes(
    *,
    session_id: str,
    nonce: int,
    cumulative_stroops: int,
    sac_contract: str,
    recipient: str,
    expiry_ledger: int,
) -> bytes:
    """Build deterministic domain-separated signing bytes for an MPP Session voucher."""
    parts = [
        VOUCHER_DOMAIN,
        session_id,
        str(nonce),
        str(cumulative_stroops),
        sac_contract,
        recipient,
        str(expiry_ledger),
    ]
    return "|".join(parts).encode("utf-8")


def sign_session_voucher(
    keypair: Keypair,
    *,
    session_id: str,
    nonce: int,
    cumulative_stroops: int,
    sac_contract: str,
    recipient: str,
    expiry_ledger: int,
) -> str:
    """Sign an MPP Session cumulative payment voucher with Ed25519."""
    msg = canonical_voucher_bytes(
        session_id=session_id,
        nonce=nonce,
        cumulative_stroops=cumulative_stroops,
        sac_contract=sac_contract,
        recipient=recipient,
        expiry_ledger=expiry_ledger,
    )
    sig = keypair.sign(msg)
    return base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")


def verify_session_voucher(
    public_key: str,
    signature_b64: str,
    *,
    session_id: str,
    nonce: int,
    cumulative_stroops: int,
    sac_contract: str,
    recipient: str,
    expiry_ledger: int,
) -> bool:
    """Verify an Ed25519 signature over a canonical MPP Session voucher."""
    try:
        padded = signature_b64.strip()
        rem = len(padded) % 4
        if rem:
            padded += "=" * (4 - rem)
        sig = base64.urlsafe_b64decode(padded.encode("ascii"))
        msg = canonical_voucher_bytes(
            session_id=session_id,
            nonce=nonce,
            cumulative_stroops=cumulative_stroops,
            sac_contract=sac_contract,
            recipient=recipient,
            expiry_ledger=expiry_ledger,
        )
        Keypair.from_public_key(public_key).verify(msg, sig)
        return True
    except (BadSignatureError, ValueError, Exception):
        return False
