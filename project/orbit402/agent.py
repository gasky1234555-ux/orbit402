"""Orbit402 Autonomous Python Agent Client with Policy Guard & Dual-Protocol 402 Negotiation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx
from stellar_sdk import Keypair

from .config import StellarConfig
from .crypto import sign_session_voucher
from .policy import AgentPolicy, PolicyGuard, PolicyViolationError
from .protocols import (
    HEADER_MPP_AUTHORIZATION,
    HEADER_MPP_CHALLENGE,
    HEADER_MPP_RECEIPT,
    HEADER_X402_REQUIRED,
    HEADER_X402_RESPONSE,
    HEADER_X402_SIGNATURE,
    decode_receipt_header,
    encode_mpp_authorization,
    encode_x402_signature,
    parse_mpp_www_authenticate,
    parse_x402_required_header,
)
from .stellar_sac import SorobanSACClient, build_sac_transfer_auth_entry


@dataclass
class AgentSessionState:
    """Client-side state for an open MPP high-frequency metered session."""

    session_id: str
    approve_tx_hash: str
    approve_ledger: int
    cap_stroops: int
    expiry_ledger: int
    sac_contract: str
    recipient: str
    nonce: int = 0
    cumulative_stroops: int = 0


class Orbit402Agent:
    """Autonomous HTTP client that transparently handles HTTP 402 via x402 and MPP."""

    def __init__(
        self,
        *,
        base_url: str,
        agent_kp: Keypair,
        policy: AgentPolicy | None = None,
        sac_client: SorobanSACClient | None = None,
        config: StellarConfig | None = None,
        http_client: httpx.Client | None = None,
        report_blocks_to_gateway: bool = True,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.agent_kp = agent_kp
        self.config = config or (sac_client.config if sac_client else StellarConfig())
        self.sac = sac_client or SorobanSACClient(self.config)
        self.guard = PolicyGuard(policy or AgentPolicy())
        self.http = http_client or httpx.Client(base_url=self.base_url, timeout=90.0)
        self.report_blocks_to_gateway = report_blocks_to_gateway

    def _report_block(self, exc: PolicyViolationError, *, protocol: str, resource: str, amount_stroops: int) -> None:
        if not self.report_blocks_to_gateway:
            return
        try:
            self.http.post(
                "/api/audit/client-block",
                json={
                    "protocol": protocol,
                    "resource": resource,
                    "payer": self.agent_kp.public_key,
                    "rule": exc.rule,
                    "reason": exc.reason,
                    "amountStroops": amount_stroops,
                },
            )
        except Exception:
            pass

    def request_x402(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
    ) -> tuple[httpx.Response, dict[str, Any]]:
        """Execute an x402 Pull (gas-sponsored Soroban AuthEntry) paid request."""
        r1 = self.http.request(
            method, path, json=json_body, headers={"X-Payment-Protocol": "x402"}
        )
        if r1.status_code != 402:
            return r1, {}

        challenge = parse_x402_required_header(r1.headers[HEADER_X402_REQUIRED])
        current_ledger = self.sac.get_latest_ledger()
        try:
            self.guard.evaluate_challenge(challenge, current_ledger=current_ledger)
        except PolicyViolationError as exc:
            self._report_block(
                exc, protocol="x402", resource=path, amount_stroops=challenge.amount_stroops
            )
            raise

        auth_entry_xdr = build_sac_transfer_auth_entry(
            self.agent_kp,
            sac_contract=challenge.sac_contract,
            recipient=challenge.recipient,
            amount_stroops=challenge.amount_stroops,
            valid_until_ledger=challenge.max_ledger,
            network_passphrase=self.config.network_passphrase,
        )
        sig_header = encode_x402_signature(
            challenge_id=challenge.challenge_id,
            payer=self.agent_kp.public_key,
            auth_entry_xdr=auth_entry_xdr,
            network=challenge.network,
        )
        r2 = self.http.request(
            method,
            path,
            json=json_body,
            headers={
                "X-Payment-Protocol": "x402",
                HEADER_X402_SIGNATURE: sig_header,
            },
        )
        r2.raise_for_status()
        self.guard.record_spend(challenge.amount_stroops)
        receipt = decode_receipt_header(r2.headers[HEADER_X402_RESPONSE])
        return r2, receipt

    def request_mpp_charge(
        self,
        method: str,
        path: str,
        *,
        mode: str = "pull",
        json_body: dict[str, Any] | None = None,
    ) -> tuple[httpx.Response, dict[str, Any]]:
        """Execute an MPP Charge request in either 'pull' (gas-sponsored) or 'push' mode."""
        r1 = self.http.request(
            method, path, json=json_body, headers={"X-Payment-Protocol": "mpp"}
        )
        if r1.status_code != 402:
            return r1, {}

        challenge = parse_mpp_www_authenticate(r1.headers[HEADER_MPP_CHALLENGE])
        current_ledger = self.sac.get_latest_ledger()
        try:
            self.guard.evaluate_challenge(challenge, current_ledger=current_ledger)
        except PolicyViolationError as exc:
            self._report_block(
                exc, protocol="mpp", resource=path, amount_stroops=challenge.amount_stroops
            )
            raise

        if mode == "pull":
            auth_entry_xdr = build_sac_transfer_auth_entry(
                self.agent_kp,
                sac_contract=challenge.sac_contract,
                recipient=challenge.recipient,
                amount_stroops=challenge.amount_stroops,
                valid_until_ledger=challenge.max_ledger,
                network_passphrase=self.config.network_passphrase,
            )
            cred: dict[str, Any] = {
                "intent": "charge",
                "mode": "pull",
                "challengeId": challenge.challenge_id,
                "payer": self.agent_kp.public_key,
                "authEntryXdr": auth_entry_xdr,
            }
        elif mode == "push":
            settlement = self.sac.submit_direct_transfer(
                self.agent_kp,
                recipient=challenge.recipient,
                amount_stroops=challenge.amount_stroops,
            )
            cred = {
                "intent": "charge",
                "mode": "push",
                "challengeId": challenge.challenge_id,
                "payer": self.agent_kp.public_key,
                "txHash": settlement.tx_hash,
            }
        else:
            raise ValueError(f"Unsupported MPP mode: {mode}")

        r2 = self.http.request(
            method,
            path,
            json=json_body,
            headers={
                "X-Payment-Protocol": "mpp",
                HEADER_MPP_AUTHORIZATION: encode_mpp_authorization(cred),
            },
        )
        r2.raise_for_status()
        self.guard.record_spend(challenge.amount_stroops)
        receipt = decode_receipt_header(r2.headers[HEADER_MPP_RECEIPT])
        return r2, receipt

    def open_mpp_session(
        self,
        *,
        cap_stroops: int,
        ttl_ledgers: int = 300,
    ) -> AgentSessionState:
        """Open an MPP Session via a real on-chain SEP-41 SAC approve() transaction."""
        status = self.http.get("/api/status").json()
        sponsor = str(status["sponsor"])
        recipient = str(status["treasury"])
        sac_contract = str(status["sacContract"])
        latest_ledger = int(status["latestLedger"])
        expiry_ledger = latest_ledger + ttl_ledgers

        try:
            self.guard.evaluate_session_cap(cap_stroops, sac_contract, recipient)
        except PolicyViolationError as exc:
            self._report_block(
                exc, protocol="mpp", resource="/v1/mpp/sessions/open", amount_stroops=cap_stroops
            )
            raise

        approve_tx_hash, approve_ledger = self.sac.submit_approve(
            self.agent_kp,
            spender=sponsor,
            amount_stroops=cap_stroops,
            expiration_ledger=expiry_ledger,
        )
        resp = self.http.post(
            "/v1/mpp/sessions/open",
            json={
                "agent": self.agent_kp.public_key,
                "approveTxHash": approve_tx_hash,
                "capStroops": cap_stroops,
                "expiryLedger": expiry_ledger,
            },
        )
        resp.raise_for_status()
        data = resp.json()
        return AgentSessionState(
            session_id=str(data["sessionId"]),
            approve_tx_hash=approve_tx_hash,
            approve_ledger=approve_ledger,
            cap_stroops=cap_stroops,
            expiry_ledger=expiry_ledger,
            sac_contract=sac_contract,
            recipient=recipient,
        )

    def call_in_session(
        self,
        session: AgentSessionState,
        method: str,
        path: str,
        *,
        price_stroops: int,
        json_body: dict[str, Any] | None = None,
    ) -> tuple[httpx.Response, dict[str, Any]]:
        """Execute a sub-10ms micro-metered call using an Ed25519 cumulative voucher."""
        next_nonce = session.nonce + 1
        next_cum = session.cumulative_stroops + price_stroops
        if next_cum > session.cap_stroops:
            raise PolicyViolationError(
                "SESSION_CAP_EXCEEDED",
                f"Cumulative {next_cum} exceeds session cap {session.cap_stroops}",
                session.session_id,
            )
        sig = sign_session_voucher(
            self.agent_kp,
            session_id=session.session_id,
            nonce=next_nonce,
            cumulative_stroops=next_cum,
            sac_contract=session.sac_contract,
            recipient=session.recipient,
            expiry_ledger=session.expiry_ledger,
        )
        auth_header = encode_mpp_authorization(
            {
                "intent": "session",
                "sessionId": session.session_id,
                "nonce": next_nonce,
                "cumulativeStroops": next_cum,
                "signature": sig,
            }
        )
        resp = self.http.request(
            method,
            path,
            json=json_body,
            headers={
                "X-Payment-Protocol": "mpp",
                HEADER_MPP_AUTHORIZATION: auth_header,
            },
        )
        resp.raise_for_status()
        session.nonce = next_nonce
        session.cumulative_stroops = next_cum
        self.guard.record_spend(price_stroops)
        receipt = decode_receipt_header(resp.headers[HEADER_MPP_RECEIPT])
        return resp, receipt

    def settle_mpp_session(self, session: AgentSessionState) -> dict[str, Any]:
        """Settle accumulated MPP Session usage on-chain via one SAC transfer_from()."""
        resp = self.http.post(f"/v1/mpp/sessions/{session.session_id}/settle")
        resp.raise_for_status()
        return resp.json()
