"""Dual-protocol codecs for x402 and Machine Payments Protocol (MPP) over HTTP 402."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .crypto import b64url_decode_json, b64url_encode_json

# Standard HTTP header names
HEADER_X402_REQUIRED = "PAYMENT-REQUIRED"
HEADER_X402_SIGNATURE = "PAYMENT-SIGNATURE"
HEADER_X402_RESPONSE = "PAYMENT-RESPONSE"

HEADER_MPP_CHALLENGE = "WWW-Authenticate"
HEADER_MPP_AUTHORIZATION = "Authorization"
HEADER_MPP_RECEIPT = "Payment-Receipt"

_AUTH_PARAM_RE = re.compile(r'([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^\s,]+))')


@dataclass(frozen=True)
class PaymentChallenge:
    """Normalized payment challenge shared between x402 and MPP."""

    challenge_id: str
    protocol: str  # "x402" or "mpp"
    intent: str  # "charge" or "session"
    network: str  # CAIP-2, e.g. "stellar:testnet"
    asset_code: str
    sac_contract: str
    recipient: str
    sponsor: str
    amount_stroops: int
    created_ledger: int
    max_ledger: int
    resource: str
    are_fees_sponsored: bool = True
    description: str = ""
    realm: str = "orbit402"

    def to_x402_dict(self) -> dict[str, Any]:
        return {
            "x402Version": 2,
            "challengeId": self.challenge_id,
            "resource": self.resource,
            "description": self.description,
            "accepts": [
                {
                    "scheme": "exact",
                    "network": self.network,
                    "asset": self.sac_contract,
                    "assetCode": self.asset_code,
                    "amount": str(self.amount_stroops),
                    "payTo": self.recipient,
                    "maxLedger": self.max_ledger,
                    "extra": {
                        "areFeesSponsored": self.are_fees_sponsored,
                        "sponsor": self.sponsor,
                        "createdLedger": self.created_ledger,
                    },
                }
            ],
        }

    def to_x402_header(self) -> str:
        return b64url_encode_json(self.to_x402_dict())

    def to_mpp_request_dict(self) -> dict[str, Any]:
        return {
            "amount": str(self.amount_stroops),
            "currency": self.sac_contract,
            "assetCode": self.asset_code,
            "recipient": self.recipient,
            "sponsor": self.sponsor,
            "network": self.network,
            "maxLedger": self.max_ledger,
            "createdLedger": self.created_ledger,
            "areFeesSponsored": self.are_fees_sponsored,
            "resource": self.resource,
            "description": self.description,
        }

    def to_mpp_www_authenticate(self) -> str:
        req_b64 = b64url_encode_json(self.to_mpp_request_dict())
        return (
            f'Payment id="{self.challenge_id}", realm="{self.realm}", '
            f'method="stellar", intent="{self.intent}", request="{req_b64}"'
        )


def parse_x402_required_header(header_value: str) -> PaymentChallenge:
    """Parse base64-encoded x402 PAYMENT-REQUIRED header into a PaymentChallenge."""
    data = b64url_decode_json(header_value)
    accepts = data.get("accepts")
    if not isinstance(accepts, list) or not accepts:
        raise ValueError("x402 PAYMENT-REQUIRED missing accepts[]")
    opt = accepts[0]
    extra = opt.get("extra") or {}
    return PaymentChallenge(
        challenge_id=str(data["challengeId"]),
        protocol="x402",
        intent="charge",
        network=str(opt["network"]),
        asset_code=str(opt.get("assetCode", "XLM")),
        sac_contract=str(opt["asset"]),
        recipient=str(opt["payTo"]),
        sponsor=str(extra.get("sponsor", "")),
        amount_stroops=int(opt["amount"]),
        created_ledger=int(extra.get("createdLedger", 0)),
        max_ledger=int(opt["maxLedger"]),
        resource=str(data.get("resource", "")),
        are_fees_sponsored=bool(extra.get("areFeesSponsored", True)),
        description=str(data.get("description", "")),
    )


def parse_mpp_www_authenticate(header_value: str) -> PaymentChallenge:
    """Parse RFC 7235 `WWW-Authenticate: Payment ...` header into a PaymentChallenge."""
    stripped = header_value.strip()
    if not stripped.lower().startswith("payment "):
        raise ValueError("WWW-Authenticate header is not a Payment challenge")
    params = _parse_auth_params(stripped[len("payment ") :])
    if params.get("method") != "stellar":
        raise ValueError(f"Unsupported MPP method: {params.get('method')}")
    req_data = b64url_decode_json(params["request"])
    return PaymentChallenge(
        challenge_id=params["id"],
        protocol="mpp",
        intent=params.get("intent", "charge"),
        network=str(req_data["network"]),
        asset_code=str(req_data.get("assetCode", "XLM")),
        sac_contract=str(req_data["currency"]),
        recipient=str(req_data["recipient"]),
        sponsor=str(req_data.get("sponsor", "")),
        amount_stroops=int(req_data["amount"]),
        created_ledger=int(req_data.get("createdLedger", 0)),
        max_ledger=int(req_data["maxLedger"]),
        resource=str(req_data.get("resource", "")),
        are_fees_sponsored=bool(req_data.get("areFeesSponsored", True)),
        description=str(req_data.get("description", "")),
        realm=params.get("realm", "orbit402"),
    )


def encode_x402_signature(
    *,
    challenge_id: str,
    payer: str,
    auth_entry_xdr: str,
    network: str,
) -> str:
    """Encode an x402 PAYMENT-SIGNATURE header payload."""
    return b64url_encode_json(
        {
            "x402Version": 2,
            "scheme": "exact",
            "network": network,
            "challengeId": challenge_id,
            "payload": {
                "payer": payer,
                "authEntryXdr": auth_entry_xdr,
            },
        }
    )


def decode_x402_signature(header_value: str) -> dict[str, Any]:
    """Decode and validate structure of x402 PAYMENT-SIGNATURE header."""
    data = b64url_decode_json(header_value)
    payload = data.get("payload")
    if not isinstance(payload, dict) or "authEntryXdr" not in payload or "challengeId" not in data:
        raise ValueError("Malformed x402 PAYMENT-SIGNATURE payload")
    return data


def encode_mpp_authorization(credential: dict[str, Any]) -> str:
    """Encode an MPP `Authorization: Payment <base64url>` header."""
    return f"Payment {b64url_encode_json(credential)}"


def decode_mpp_authorization(header_value: str) -> dict[str, Any]:
    """Decode an MPP `Authorization: Payment <base64url>` header."""
    stripped = header_value.strip()
    if not stripped.lower().startswith("payment "):
        raise ValueError("Authorization header must use Payment scheme")
    token = stripped[len("payment ") :].strip()
    return b64url_decode_json(token)


def encode_receipt_header(receipt: dict[str, Any]) -> str:
    """Encode x402 PAYMENT-RESPONSE or MPP Payment-Receipt header."""
    return b64url_encode_json(receipt)


def decode_receipt_header(header_value: str) -> dict[str, Any]:
    """Decode PAYMENT-RESPONSE or Payment-Receipt header."""
    return b64url_decode_json(header_value)


def _parse_auth_params(raw: str) -> dict[str, str]:
    params: dict[str, str] = {}
    for match in _AUTH_PARAM_RE.finditer(raw):
        key = match.group(1)
        val = match.group(2) if match.group(2) is not None else match.group(3)
        params[key] = val
    return params
