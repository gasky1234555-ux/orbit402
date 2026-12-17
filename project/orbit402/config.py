"""Configuration constants and Stellar Testnet parameters for Orbit402."""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path

from stellar_sdk import Asset, Network

STROOPS_PER_XLM = 10_000_000
TESTNET_PASSPHRASE = Network.TESTNET_NETWORK_PASSPHRASE
TESTNET_CAIP2 = "stellar:testnet"
DEFAULT_SOROBAN_RPC_URL = "https://soroban-testnet.stellar.org"
DEFAULT_HORIZON_URL = "https://horizon-testnet.stellar.org"
DEFAULT_FRIENDBOT_URL = "https://friendbot.stellar.org"
NATIVE_XLM_TESTNET_SAC = Asset.native().contract_id(TESTNET_PASSPHRASE)
STELLAR_EXPERT_TESTNET_TX = "https://stellar.expert/explorer/testnet/tx/"
STELLAR_EXPERT_TESTNET_ACCOUNT = "https://stellar.expert/explorer/testnet/account/"

DEFAULT_KEYSTORE_PATH = Path(__file__).resolve().parent.parent / ".testnet_keys.json"


def xlm_to_stroops(xlm: str | float | Decimal) -> int:
    """Convert XLM decimal amount to exact integer stroops without float drift."""
    dec = Decimal(str(xlm))
    if dec < 0:
        raise ValueError("Amount must be non-negative")
    return int((dec * STROOPS_PER_XLM).to_integral_exact())


def stroops_to_xlm(stroops: int) -> str:
    """Format integer stroops as a clean XLM decimal string."""
    dec = Decimal(stroops) / Decimal(STROOPS_PER_XLM)
    text = format(dec.normalize(), "f")
    return text if "." in text else f"{text}.0"


def explorer_tx_url(tx_hash: str) -> str:
    """Return Stellar Expert Testnet link for a transaction hash."""
    return f"{STELLAR_EXPERT_TESTNET_TX}{tx_hash}"


@dataclass(frozen=True)
class StellarConfig:
    """Runtime network configuration (defaults to Stellar Testnet)."""

    rpc_url: str = DEFAULT_SOROBAN_RPC_URL
    horizon_url: str = DEFAULT_HORIZON_URL
    friendbot_url: str = DEFAULT_FRIENDBOT_URL
    network_passphrase: str = TESTNET_PASSPHRASE
    caip2_network: str = TESTNET_CAIP2
    asset_code: str = "XLM"
    sac_contract_id: str = NATIVE_XLM_TESTNET_SAC
    challenge_ttl_ledgers: int = 24  # ~120s at ~5s/ledger
    base_fee_stroops: int = 1000
