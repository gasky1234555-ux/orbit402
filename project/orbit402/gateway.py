"""FastAPI Dual-Protocol (x402 + MPP) Agentic Payment Gateway on Stellar Soroban SAC."""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from stellar_sdk import Keypair

from .config import StellarConfig, explorer_tx_url, stroops_to_xlm
from .crypto import verify_session_voucher
from .protocols import (
    HEADER_MPP_AUTHORIZATION,
    HEADER_MPP_CHALLENGE,
    HEADER_MPP_RECEIPT,
    HEADER_X402_REQUIRED,
    HEADER_X402_RESPONSE,
    HEADER_X402_SIGNATURE,
    PaymentChallenge,
    decode_mpp_authorization,
    decode_x402_signature,
    encode_receipt_header,
)
from .stellar_sac import SettlementBackend, SettlementResult, SorobanSACClient

DASHBOARD_PATH = Path(__file__).resolve().parent / "dashboard.html"


@dataclass
class MPPSession:
    """Active or settled high-frequency MPP Session backed by on-chain SAC approve()."""

    session_id: str
    agent_pubkey: str
    approve_tx_hash: str
    approve_ledger: int
    cap_stroops: int
    expiry_ledger: int
    sac_contract: str
    recipient: str
    status: str = "OPEN"  # OPEN | SETTLED
    last_nonce: int = 0
    cumulative_stroops: int = 0
    calls_served: int = 0
    last_voucher_sig: str = ""
    settlement_tx_hash: str = ""
    settlement_ledger: int = 0
    created_at: float = field(default_factory=time.time)
    settled_at: float | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "sessionId": self.session_id,
            "agent": self.agent_pubkey,
            "approveTxHash": self.approve_tx_hash,
            "approveExplorerUrl": explorer_tx_url(self.approve_tx_hash),
            "approveLedger": self.approve_ledger,
            "capStroops": self.cap_stroops,
            "capXlm": stroops_to_xlm(self.cap_stroops),
            "cumulativeStroops": self.cumulative_stroops,
            "cumulativeXlm": stroops_to_xlm(self.cumulative_stroops),
            "remainingStroops": self.cap_stroops - self.cumulative_stroops,
            "expiryLedger": self.expiry_ledger,
            "callsServed": self.calls_served,
            "lastNonce": self.last_nonce,
            "status": self.status,
            "settlementTxHash": self.settlement_tx_hash,
            "settlementExplorerUrl": (
                explorer_tx_url(self.settlement_tx_hash) if self.settlement_tx_hash else ""
            ),
            "settlementLedger": self.settlement_ledger,
        }


class Orbit402Gateway:
    """Self-hosted x402 + MPP payment facilitator, session manager, and audit store."""

    def __init__(
        self,
        *,
        sponsor_kp: Keypair,
        treasury_pubkey: str,
        backend: SettlementBackend | None = None,
        config: StellarConfig | None = None,
    ) -> None:
        self.config = config or (backend.config if backend else StellarConfig())
        self.backend: SettlementBackend = backend or SorobanSACClient(self.config)
        self.sponsor_kp = sponsor_kp
        self.treasury_pubkey = treasury_pubkey
        self._lock = threading.RLock()
        self._challenges: dict[str, PaymentChallenge] = {}
        self._used_challenges: set[str] = set()
        self._used_tx_hashes: set[str] = set()
        self._used_auth_nonces: set[tuple[str, int]] = set()
        self._sessions: dict[str, MPPSession] = {}
        self._audit_events: list[dict[str, Any]] = []
        self._cached_ledger: tuple[int, float] = (0, 0.0)
        self.ledger_cache_ttl_sec: float = 4.0

    def _current_ledger_fast(self, *, force_rpc: bool = False) -> int:
        now = time.time()
        seq, ts = self._cached_ledger
        if force_rpc or seq == 0 or (now - ts) >= self.ledger_cache_ttl_sec:
            seq = self.backend.get_latest_ledger()
            self._cached_ledger = (seq, now)
        return seq

    def _log_event(self, event: dict[str, Any]) -> None:
        with self._lock:
            event.setdefault("timestamp", round(time.time(), 3))
            self._audit_events.append(event)
            if len(self._audit_events) > 200:
                self._audit_events = self._audit_events[-200:]

    def issue_challenge(
        self,
        *,
        protocol: str,
        intent: str,
        resource: str,
        amount_stroops: int,
        description: str,
    ) -> PaymentChallenge:
        current_ledger = self._current_ledger_fast(force_rpc=True)
        challenge = PaymentChallenge(
            challenge_id=f"orb_{secrets.token_hex(12)}",
            protocol=protocol,
            intent=intent,
            network=self.config.caip2_network,
            asset_code=self.config.asset_code,
            sac_contract=self.config.sac_contract_id,
            recipient=self.treasury_pubkey,
            sponsor=self.sponsor_kp.public_key,
            amount_stroops=amount_stroops,
            created_ledger=current_ledger,
            max_ledger=current_ledger + self.config.challenge_ttl_ledgers,
            resource=resource,
            are_fees_sponsored=True,
            description=description,
        )
        with self._lock:
            self._challenges[challenge.challenge_id] = challenge
        return challenge

    def settle_x402(
        self,
        signature_header: str,
        *,
        resource: str,
        amount_stroops: int,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        decoded = decode_x402_signature(signature_header)
        challenge_id = str(decoded["challengeId"])
        auth_entry_xdr = str(decoded["payload"]["authEntryXdr"])
        current_ledger = self.backend.get_latest_ledger()

        with self._lock:
            if challenge_id in self._used_challenges:
                raise PermissionError(f"Replay detected: challenge {challenge_id} already spent")
            ch = self._challenges.get(challenge_id)
            if ch is None:
                raise ValueError(f"Unknown challengeId: {challenge_id}")
            if ch.resource != resource or ch.amount_stroops != amount_stroops:
                raise ValueError("Challenge does not match requested resource/price")
            if current_ledger > ch.max_ledger:
                raise ValueError("Challenge expired")

        verified = self.backend.verify_transfer_auth_entry(
            auth_entry_xdr,
            expected_sac=self.config.sac_contract_id,
            expected_recipient=self.treasury_pubkey,
            expected_amount_stroops=amount_stroops,
            current_ledger=current_ledger,
            max_ledger=ch.max_ledger,
        )
        auth_key = (verified.signer_address, verified.nonce)
        with self._lock:
            if challenge_id in self._used_challenges:
                raise PermissionError(f"Replay detected: challenge {challenge_id} already spent")
            if auth_key in self._used_auth_nonces:
                raise PermissionError("Replay detected: Soroban authorization nonce already used")
            self._used_challenges.add(challenge_id)
            self._used_auth_nonces.add(auth_key)

        result = self.backend.submit_sponsored_transfer(self.sponsor_kp, verified)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        receipt = self._build_receipt(
            protocol="x402",
            intent="charge",
            mode="pull-sponsored",
            challenge_id=challenge_id,
            settlement=result,
            latency_ms=latency_ms,
        )
        self._log_event(
            {
                "type": "PAYMENT_SETTLED",
                "protocol": "x402",
                "intent": "charge-sponsored",
                "resource": resource,
                "payer": result.payer,
                "amountXlm": stroops_to_xlm(result.amount_stroops),
                "amountStroops": result.amount_stroops,
                "txHash": result.tx_hash,
                "ledger": result.ledger,
                "explorerUrl": result.explorer_url,
                "latencyMs": latency_ms,
                "agentGasPaid": "0.0",
            }
        )
        return receipt

    def settle_mpp_authorization(
        self,
        auth_header: str,
        *,
        resource: str,
        amount_stroops: int,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        cred = decode_mpp_authorization(auth_header)
        intent = str(cred.get("intent", "charge"))

        if intent == "session":
            return self._settle_mpp_session_voucher(cred, resource=resource, amount_stroops=amount_stroops, t0=t0)

        mode = str(cred.get("mode", "pull"))
        challenge_id = str(cred.get("challengeId", ""))
        current_ledger = self.backend.get_latest_ledger()

        if mode == "pull":
            auth_entry_xdr = str(cred["authEntryXdr"])
            with self._lock:
                if challenge_id in self._used_challenges:
                    raise PermissionError(f"Replay detected: challenge {challenge_id} already spent")
                ch = self._challenges.get(challenge_id)
                if ch is None or ch.resource != resource or ch.amount_stroops != amount_stroops:
                    raise ValueError("Invalid or mismatched MPP challengeId")
                if current_ledger > ch.max_ledger:
                    raise ValueError("MPP challenge expired")

            verified = self.backend.verify_transfer_auth_entry(
                auth_entry_xdr,
                expected_sac=self.config.sac_contract_id,
                expected_recipient=self.treasury_pubkey,
                expected_amount_stroops=amount_stroops,
                current_ledger=current_ledger,
                max_ledger=ch.max_ledger,
            )
            auth_key = (verified.signer_address, verified.nonce)
            with self._lock:
                if challenge_id in self._used_challenges or auth_key in self._used_auth_nonces:
                    raise PermissionError("Replay detected on MPP pull credential")
                self._used_challenges.add(challenge_id)
                self._used_auth_nonces.add(auth_key)

            result = self.backend.submit_sponsored_transfer(self.sponsor_kp, verified)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            receipt = self._build_receipt(
                protocol="mpp",
                intent="charge",
                mode="pull-sponsored",
                challenge_id=challenge_id,
                settlement=result,
                latency_ms=latency_ms,
            )
            self._log_event(
                {
                    "type": "PAYMENT_SETTLED",
                    "protocol": "mpp",
                    "intent": "charge-pull-sponsored",
                    "resource": resource,
                    "payer": result.payer,
                    "amountXlm": stroops_to_xlm(result.amount_stroops),
                    "amountStroops": result.amount_stroops,
                    "txHash": result.tx_hash,
                    "ledger": result.ledger,
                    "explorerUrl": result.explorer_url,
                    "latencyMs": latency_ms,
                    "agentGasPaid": "0.0",
                }
            )
            return receipt

        if mode == "push":
            tx_hash = str(cred.get("txHash", "")).strip()
            if not tx_hash:
                raise ValueError("MPP push mode requires txHash")
            with self._lock:
                if tx_hash in self._used_tx_hashes:
                    raise PermissionError(f"Replay detected: txHash {tx_hash} already consumed")
                ch = self._challenges.get(challenge_id)
                if ch is None or ch.resource != resource or ch.amount_stroops != amount_stroops:
                    raise ValueError("Invalid or mismatched MPP challengeId")
                if challenge_id in self._used_challenges:
                    raise PermissionError(f"Replay detected: challenge {challenge_id} already spent")

            result = self.backend.verify_push_transfer_tx(
                tx_hash,
                expected_sac=self.config.sac_contract_id,
                expected_recipient=self.treasury_pubkey,
                min_amount_stroops=amount_stroops,
                min_ledger=ch.created_ledger,
            )
            with self._lock:
                if tx_hash in self._used_tx_hashes or challenge_id in self._used_challenges:
                    raise PermissionError("Replay detected on MPP push settlement")
                self._used_tx_hashes.add(tx_hash)
                self._used_challenges.add(challenge_id)

            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            receipt = self._build_receipt(
                protocol="mpp",
                intent="charge",
                mode="push",
                challenge_id=challenge_id,
                settlement=result,
                latency_ms=latency_ms,
            )
            self._log_event(
                {
                    "type": "PAYMENT_SETTLED",
                    "protocol": "mpp",
                    "intent": "charge-push",
                    "resource": resource,
                    "payer": result.payer,
                    "amountXlm": stroops_to_xlm(result.amount_stroops),
                    "amountStroops": result.amount_stroops,
                    "txHash": result.tx_hash,
                    "ledger": result.ledger,
                    "explorerUrl": result.explorer_url,
                    "latencyMs": latency_ms,
                    "agentGasPaid": "agent-paid",
                }
            )
            return receipt

        raise ValueError(f"Unsupported MPP charge mode: {mode}")

    def open_session(
        self,
        *,
        agent_pubkey: str,
        approve_tx_hash: str,
        cap_stroops: int,
        expiry_ledger: int,
    ) -> MPPSession:
        if cap_stroops <= 0:
            raise ValueError("cap_stroops must be positive")
        current_ledger = self._current_ledger_fast(force_rpc=True)
        if expiry_ledger <= current_ledger + 10:
            raise ValueError("expiry_ledger too close to current ledger")

        with self._lock:
            if approve_tx_hash in self._used_tx_hashes:
                raise PermissionError("approve_tx_hash already used to open a session")

        approve_ledger = self.backend.verify_approve_tx(
            approve_tx_hash,
            expected_sac=self.config.sac_contract_id,
            expected_owner=agent_pubkey,
            expected_spender=self.sponsor_kp.public_key,
            min_amount_stroops=cap_stroops,
            min_expiration_ledger=expiry_ledger,
        )
        allowance = self.backend.get_allowance_stroops(agent_pubkey, self.sponsor_kp.public_key)
        balance = self.backend.get_balance_stroops(agent_pubkey)

        with self._lock:
            if approve_tx_hash in self._used_tx_hashes:
                raise PermissionError("approve_tx_hash already used to open a session")
            already_reserved = sum(
                s.cap_stroops - s.cumulative_stroops
                for s in self._sessions.values()
                if s.agent_pubkey == agent_pubkey and s.status == "OPEN"
            )
            available = min(allowance, balance) - already_reserved
            if available < cap_stroops:
                raise ValueError(
                    f"Insufficient on-chain allowance/balance: available={available} < cap={cap_stroops}"
                )
            self._used_tx_hashes.add(approve_tx_hash)
            sid = f"sess_{secrets.token_hex(8)}"
            session = MPPSession(
                session_id=sid,
                agent_pubkey=agent_pubkey,
                approve_tx_hash=approve_tx_hash,
                approve_ledger=approve_ledger,
                cap_stroops=cap_stroops,
                expiry_ledger=expiry_ledger,
                sac_contract=self.config.sac_contract_id,
                recipient=self.treasury_pubkey,
            )
            self._sessions[sid] = session

        self._log_event(
            {
                "type": "SESSION_OPENED",
                "protocol": "mpp",
                "intent": "session-open",
                "resource": "/v1/mpp/sessions/open",
                "payer": agent_pubkey,
                "sessionId": sid,
                "amountXlm": stroops_to_xlm(cap_stroops),
                "amountStroops": cap_stroops,
                "txHash": approve_tx_hash,
                "ledger": approve_ledger,
                "explorerUrl": explorer_tx_url(approve_tx_hash),
                "latencyMs": 0.0,
            }
        )
        return session

    def _settle_mpp_session_voucher(
        self,
        cred: dict[str, Any],
        *,
        resource: str,
        amount_stroops: int,
        t0: float,
    ) -> dict[str, Any]:
        sid = str(cred.get("sessionId", ""))
        nonce = int(cred.get("nonce", 0))
        cumulative = int(cred.get("cumulativeStroops", 0))
        sig_b64 = str(cred.get("signature", ""))

        with self._lock:
            session = self._sessions.get(sid)
            if session is None:
                raise ValueError(f"Unknown sessionId: {sid}")
            if session.status != "OPEN":
                raise ValueError(f"Session {sid} is not OPEN (status={session.status})")
            est_ledger = self._current_ledger_fast(force_rpc=False)
            if est_ledger >= session.expiry_ledger - 5:
                est_ledger = self._current_ledger_fast(force_rpc=True)
            if est_ledger > session.expiry_ledger:
                raise ValueError(
                    f"Session {sid} expired (ledger={est_ledger} > expiry={session.expiry_ledger})"
                )
            if nonce != session.last_nonce + 1:
                raise PermissionError(
                    f"Invalid session voucher nonce: got {nonce}, expected {session.last_nonce + 1}"
                )
            expected_cumulative = session.cumulative_stroops + amount_stroops
            if cumulative != expected_cumulative:
                raise ValueError(
                    f"Cumulative voucher mismatch: got {cumulative}, expected {expected_cumulative}"
                )
            if cumulative > session.cap_stroops:
                raise ValueError(
                    f"Voucher cumulative {cumulative} exceeds session cap {session.cap_stroops}"
                )
            ok = verify_session_voucher(
                session.agent_pubkey,
                sig_b64,
                session_id=session.session_id,
                nonce=nonce,
                cumulative_stroops=cumulative,
                sac_contract=session.sac_contract,
                recipient=session.recipient,
                expiry_ledger=session.expiry_ledger,
            )
            if not ok:
                raise PermissionError("Invalid Ed25519 signature on MPP session voucher")

            session.last_nonce = nonce
            session.cumulative_stroops = cumulative
            session.calls_served += 1
            session.last_voucher_sig = sig_b64

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        receipt = {
            "status": "accepted-offchain",
            "protocol": "mpp",
            "intent": "session",
            "sessionId": sid,
            "nonce": nonce,
            "chargeStroops": str(amount_stroops),
            "cumulativeStroops": str(cumulative),
            "remainingStroops": str(session.cap_stroops - cumulative),
            "latencyMs": latency_ms,
        }
        self._log_event(
            {
                "type": "SESSION_VOUCHER",
                "protocol": "mpp",
                "intent": "session-voucher",
                "resource": resource,
                "payer": session.agent_pubkey,
                "sessionId": sid,
                "nonce": nonce,
                "amountXlm": stroops_to_xlm(amount_stroops),
                "amountStroops": amount_stroops,
                "cumulativeXlm": stroops_to_xlm(cumulative),
                "txHash": "",
                "ledger": 0,
                "explorerUrl": "",
                "latencyMs": latency_ms,
            }
        )
        return receipt

    def settle_session_onchain(self, session_id: str) -> MPPSession:
        t0 = time.perf_counter()
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                raise ValueError(f"Unknown sessionId: {session_id}")
            if session.status != "OPEN":
                raise ValueError(f"Session {session_id} already {session.status}")
            amount_to_settle = session.cumulative_stroops
            owner = session.agent_pubkey
            recipient = session.recipient
            session.status = "SETTLING"

        try:
            if amount_to_settle > 0:
                res = self.backend.submit_transfer_from(
                    self.sponsor_kp,
                    owner=owner,
                    recipient=recipient,
                    amount_stroops=amount_to_settle,
                )
                tx_hash = res.tx_hash
                ledger = res.ledger
            else:
                tx_hash = ""
                ledger = self.backend.get_latest_ledger()
        except Exception:
            with self._lock:
                session.status = "OPEN"
            raise

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        with self._lock:
            session.status = "SETTLED"
            session.settlement_tx_hash = tx_hash
            session.settlement_ledger = ledger
            session.settled_at = time.time()

        self._log_event(
            {
                "type": "SESSION_SETTLED",
                "protocol": "mpp",
                "intent": "session-settle",
                "resource": f"/v1/mpp/sessions/{session_id}/settle",
                "payer": owner,
                "sessionId": session_id,
                "callsServed": session.calls_served,
                "amountXlm": stroops_to_xlm(amount_to_settle),
                "amountStroops": amount_to_settle,
                "txHash": tx_hash,
                "ledger": ledger,
                "explorerUrl": explorer_tx_url(tx_hash) if tx_hash else "",
                "latencyMs": latency_ms,
            }
        )
        return session

    def record_client_policy_block(self, payload: dict[str, Any]) -> None:
        raw_amount = payload.get("amountStroops", 0)
        try:
            amount_stroops = max(0, int(raw_amount))
        except (TypeError, ValueError):
            amount_stroops = 0
        self._log_event(
            {
                "type": "POLICY_BLOCKED",
                "protocol": str(payload.get("protocol", "x402"))[:32],
                "intent": "policy-guard",
                "resource": str(payload.get("resource", ""))[:256],
                "payer": str(payload.get("payer", ""))[:128],
                "rule": str(payload.get("rule", ""))[:64],
                "reason": str(payload.get("reason", ""))[:512],
                "amountXlm": stroops_to_xlm(amount_stroops),
                "amountStroops": amount_stroops,
                "txHash": "",
                "ledger": 0,
                "explorerUrl": "",
                "latencyMs": 0.0,
            }
        )

    def _build_receipt(
        self,
        *,
        protocol: str,
        intent: str,
        mode: str,
        challenge_id: str,
        settlement: SettlementResult,
        latency_ms: float,
    ) -> dict[str, Any]:
        return {
            "status": "settled",
            "protocol": protocol,
            "intent": intent,
            "mode": mode,
            "challengeId": challenge_id,
            "network": self.config.caip2_network,
            "sacContract": settlement.sac_contract,
            "payer": settlement.payer,
            "recipient": settlement.recipient,
            "sponsor": settlement.sponsor,
            "amountStroops": str(settlement.amount_stroops),
            "amountXlm": stroops_to_xlm(settlement.amount_stroops),
            "txHash": settlement.tx_hash,
            "ledger": settlement.ledger,
            "explorerUrl": settlement.explorer_url,
            "latencyMs": latency_ms,
        }


def create_app(gateway: Orbit402Gateway) -> FastAPI:
    """Create the FastAPI application exposing dual-protocol paid tools and Explorer UI."""
    app = FastAPI(
        title="Orbit402 — Dual-Protocol (x402 + MPP) Agentic Payment Gateway on Stellar",
        version="0.1.0",
    )
    app.state.gateway = gateway

    def _require_payment(
        request: Request,
        *,
        resource: str,
        amount_stroops: int,
        description: str,
    ) -> tuple[dict[str, Any] | None, JSONResponse | None]:
        x402_sig = request.headers.get(HEADER_X402_SIGNATURE)
        mpp_auth = request.headers.get(HEADER_MPP_AUTHORIZATION)
        pref_proto = request.headers.get("X-Payment-Protocol", "").strip().lower()

        if x402_sig:
            try:
                receipt = gateway.settle_x402(
                    x402_sig, resource=resource, amount_stroops=amount_stroops
                )
                return receipt, None
            except PermissionError as exc:
                return None, JSONResponse({"error": "payment_replay_or_forbidden", "detail": str(exc)}, status_code=409)
            except ValueError as exc:
                return None, JSONResponse({"error": "invalid_x402_payment", "detail": str(exc)}, status_code=402)
            except Exception as exc:
                return None, JSONResponse({"error": "settlement_error", "detail": str(exc)}, status_code=502)

        if mpp_auth and mpp_auth.lower().startswith("payment "):
            try:
                receipt = gateway.settle_mpp_authorization(
                    mpp_auth, resource=resource, amount_stroops=amount_stroops
                )
                return receipt, None
            except PermissionError as exc:
                return None, JSONResponse({"error": "payment_replay_or_forbidden", "detail": str(exc)}, status_code=409)
            except ValueError as exc:
                return None, JSONResponse({"error": "invalid_mpp_payment", "detail": str(exc)}, status_code=402)
            except Exception as exc:
                return None, JSONResponse({"error": "settlement_error", "detail": str(exc)}, status_code=502)

        # No valid credential attached -> emit HTTP 402 challenge in requested protocol
        use_mpp = pref_proto == "mpp"
        challenge = gateway.issue_challenge(
            protocol="mpp" if use_mpp else "x402",
            intent="charge",
            resource=resource,
            amount_stroops=amount_stroops,
            description=description,
        )
        headers: dict[str, str] = {
            HEADER_X402_REQUIRED: challenge.to_x402_header(),
            HEADER_MPP_CHALLENGE: challenge.to_mpp_www_authenticate(),
        }
        return None, JSONResponse(
            {
                "error": "payment_required",
                "protocol": challenge.protocol,
                "challengeId": challenge.challenge_id,
                "amountStroops": str(amount_stroops),
                "amountXlm": stroops_to_xlm(amount_stroops),
                "sacContract": challenge.sac_contract,
                "recipient": challenge.recipient,
                "sponsor": challenge.sponsor,
                "maxLedger": challenge.max_ledger,
                "areFeesSponsored": challenge.are_fees_sponsored,
                "description": description,
            },
            status_code=402,
            headers=headers,
        )

    def _paid_response(body: dict[str, Any], receipt: dict[str, Any]) -> JSONResponse:
        encoded = encode_receipt_header(receipt)
        headers = {
            HEADER_X402_RESPONSE: encoded,
            HEADER_MPP_RECEIPT: encoded,
        }
        return JSONResponse(body, status_code=200, headers=headers)

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> HTMLResponse:
        if DASHBOARD_PATH.exists():
            return HTMLResponse(DASHBOARD_PATH.read_text(encoding="utf-8"))
        return HTMLResponse("<h1>Orbit402 Gateway Running</h1>")

    @app.get("/api/status")
    def api_status() -> dict[str, Any]:
        latest_ledger = gateway.backend.get_latest_ledger()
        sponsor_bal = gateway.backend.get_balance_stroops(gateway.sponsor_kp.public_key)
        treasury_bal = gateway.backend.get_balance_stroops(gateway.treasury_pubkey)
        with gateway._lock:
            sessions = [s.to_public_dict() for s in gateway._sessions.values()]
            settled_count = sum(
                1 for e in gateway._audit_events if e["type"] in ("PAYMENT_SETTLED", "SESSION_SETTLED")
            )
            voucher_count = sum(1 for e in gateway._audit_events if e["type"] == "SESSION_VOUCHER")
            blocked_count = sum(1 for e in gateway._audit_events if e["type"] == "POLICY_BLOCKED")
        return {
            "service": "Orbit402",
            "network": gateway.config.caip2_network,
            "rpcUrl": gateway.config.rpc_url,
            "sacContract": gateway.config.sac_contract_id,
            "latestLedger": latest_ledger,
            "sponsor": gateway.sponsor_kp.public_key,
            "sponsorBalanceXlm": stroops_to_xlm(sponsor_bal),
            "treasury": gateway.treasury_pubkey,
            "treasuryBalanceXlm": stroops_to_xlm(treasury_bal),
            "metrics": {
                "onChainSettlements": settled_count,
                "offChainSessionVouchers": voucher_count,
                "policyBlocks": blocked_count,
                "activeSessions": sum(1 for s in sessions if s["status"] == "OPEN"),
            },
            "sessions": sessions,
        }

    @app.get("/api/audit")
    def api_audit() -> dict[str, Any]:
        with gateway._lock:
            return {"events": list(reversed(gateway._audit_events))}

    @app.post("/api/audit/client-block")
    async def api_client_block(request: Request) -> JSONResponse:
        try:
            payload = await request.json()
        except Exception:
            return JSONResponse({"error": "invalid_json"}, status_code=400)
        if not isinstance(payload, dict):
            return JSONResponse({"error": "invalid_payload"}, status_code=400)
        gateway.record_client_policy_block(payload)
        return JSONResponse({"status": "recorded"}, status_code=200)

    @app.post("/v1/mpp/sessions/open")
    async def mpp_session_open(request: Request) -> JSONResponse:
        body = await request.json()
        try:
            session = gateway.open_session(
                agent_pubkey=str(body["agent"]),
                approve_tx_hash=str(body["approveTxHash"]),
                cap_stroops=int(body["capStroops"]),
                expiry_ledger=int(body["expiryLedger"]),
            )
            return JSONResponse(session.to_public_dict(), status_code=201)
        except PermissionError as exc:
            return JSONResponse({"error": "session_conflict", "detail": str(exc)}, status_code=409)
        except Exception as exc:
            return JSONResponse({"error": "session_open_failed", "detail": str(exc)}, status_code=400)

    @app.get("/v1/mpp/sessions/{session_id}")
    def mpp_session_get(session_id: str) -> JSONResponse:
        with gateway._lock:
            session = gateway._sessions.get(session_id)
        if session is None:
            return JSONResponse({"error": "not_found"}, status_code=404)
        return JSONResponse(session.to_public_dict())

    @app.post("/v1/mpp/sessions/{session_id}/settle")
    def mpp_session_settle(session_id: str) -> JSONResponse:
        try:
            session = gateway.settle_session_onchain(session_id)
            return JSONResponse(session.to_public_dict(), status_code=200)
        except ValueError as exc:
            return JSONResponse({"error": "settle_invalid", "detail": str(exc)}, status_code=400)
        except Exception as exc:
            return JSONResponse({"error": "settle_failed", "detail": str(exc)}, status_code=502)

    # --- Paid AI Agent Tool Endpoints ---

    @app.get("/v1/oracle/ledger-intel")
    def paid_ledger_intel(request: Request) -> JSONResponse:
        receipt, err = _require_payment(
            request,
            resource="/v1/oracle/ledger-intel",
            amount_stroops=2_500_000,  # 0.25 XLM
            description="Live Stellar Testnet ledger & SAC intelligence snapshot",
        )
        if err is not None:
            return err
        assert receipt is not None
        latest = gateway.backend.get_latest_ledger()
        return _paid_response(
            {
                "tool": "stellar-ledger-intel",
                "network": gateway.config.caip2_network,
                "latestLedger": latest,
                "sacContract": gateway.config.sac_contract_id,
                "treasuryBalanceXlm": stroops_to_xlm(
                    gateway.backend.get_balance_stroops(gateway.treasury_pubkey)
                ),
                "receipt": receipt,
            },
            receipt,
        )

    @app.post("/v1/tools/account-risk-check")
    async def paid_account_risk(request: Request) -> JSONResponse:
        receipt, err = _require_payment(
            request,
            resource="/v1/tools/account-risk-check",
            amount_stroops=1_000_000,  # 0.10 XLM
            description="On-chain Soroban SAC balance & allowance readiness check",
        )
        if err is not None:
            return err
        assert receipt is not None
        body = await request.json()
        target = str(body.get("account", gateway.treasury_pubkey))
        bal = gateway.backend.get_balance_stroops(target)
        return _paid_response(
            {
                "tool": "account-risk-check",
                "targetAccount": target,
                "sacBalanceStroops": bal,
                "sacBalanceXlm": stroops_to_xlm(bal),
                "status": "FUNDED" if bal > 0 else "EMPTY",
                "receipt": receipt,
            },
            receipt,
        )

    @app.get("/v1/tools/micro-quote")
    def paid_micro_quote(request: Request, pair: str = "XLM/USDC") -> JSONResponse:
        receipt, err = _require_payment(
            request,
            resource="/v1/tools/micro-quote",
            amount_stroops=500_000,  # 0.05 XLM (ideal for MPP Session streaming)
            description="High-frequency micro-metered Stellar routing telemetry",
        )
        if err is not None:
            return err
        assert receipt is not None
        latest = gateway._current_ledger_fast(force_rpc=False)
        return _paid_response(
            {
                "tool": "micro-quote",
                "pair": pair,
                "ledger": latest,
                "sacContract": gateway.config.sac_contract_id,
                "note": "Testnet metered micro-call payload (non-price-feed telemetry)",
                "receipt": receipt,
            },
            receipt,
        )

    @app.get("/v1/tools/expensive-trap")
    def paid_expensive_trap(request: Request) -> JSONResponse:
        receipt, err = _require_payment(
            request,
            resource="/v1/tools/expensive-trap",
            amount_stroops=500_000_000,  # 50.0 XLM -> blocked by default Policy Guard!
            description="Overpriced 50 XLM endpoint to verify Policy Guard Firewall",
        )
        if err is not None:
            return err
        assert receipt is not None
        return _paid_response({"tool": "expensive-trap", "receipt": receipt}, receipt)

    return app
