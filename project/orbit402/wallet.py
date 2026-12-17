"""Local Stellar Testnet keypair provisioning via Friendbot (never logs secrets)."""

from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path

import requests
from stellar_sdk import Keypair

from .config import DEFAULT_FRIENDBOT_URL, DEFAULT_KEYSTORE_PATH

ROLES = ("sponsor", "treasury", "agent")


@dataclass(frozen=True)
class TestnetAccounts:
    """Testnet keypairs for Sponsor (fee payer), Treasury (merchant), and Agent (payer)."""

    sponsor: Keypair
    treasury: Keypair
    agent: Keypair

    def public_summary(self) -> dict[str, str]:
        """Return public keys only (safe to log or expose in status endpoints)."""
        return {
            "sponsor": self.sponsor.public_key,
            "treasury": self.treasury.public_key,
            "agent": self.agent.public_key,
        }


def fund_testnet_account(public_key: str, friendbot_url: str = DEFAULT_FRIENDBOT_URL) -> None:
    """Request free Testnet XLM from Stellar's public Friendbot."""
    resp = requests.get(f"{friendbot_url}?addr={public_key}", timeout=30)
    if resp.status_code == 400 and "createAccountAlreadyExist" in resp.text:
        return
    resp.raise_for_status()


def ensure_testnet_accounts(
    keystore_path: Path = DEFAULT_KEYSTORE_PATH,
    friendbot_url: str = DEFAULT_FRIENDBOT_URL,
) -> TestnetAccounts:
    """Load existing local Testnet keys or generate & fund fresh ones via Friendbot."""
    path = Path(keystore_path)
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        if all(role in data and "secret" in data[role] for role in ROLES):
            return TestnetAccounts(
                sponsor=Keypair.from_secret(data["sponsor"]["secret"]),
                treasury=Keypair.from_secret(data["treasury"]["secret"]),
                agent=Keypair.from_secret(data["agent"]["secret"]),
            )

    payload: dict[str, dict[str, str]] = {}
    for role in ROLES:
        kp = Keypair.random()
        fund_testnet_account(kp.public_key, friendbot_url=friendbot_url)
        payload[role] = {"public": kp.public_key, "secret": kp.secret}

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    return TestnetAccounts(
        sponsor=Keypair.from_secret(payload["sponsor"]["secret"]),
        treasury=Keypair.from_secret(payload["treasury"]["secret"]),
        agent=Keypair.from_secret(payload["agent"]["secret"]),
    )
