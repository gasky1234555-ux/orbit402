"""FastAPI ASGI integration tests for x402, MPP Charge, MPP Session, Replay Defense, and Policy Guard."""

from __future__ import annotations

import secrets

from fastapi.testclient import TestClient
import pytest
from stellar_sdk import Keypair

from orbit402.agent import Orbit402Agent
from orbit402.config import StellarConfig, explorer_tx_url, xlm_to_stroops
from orbit402.gateway import Orbit402Gateway, create_app
from orbit402.policy import AgentPolicy, PolicyViolationError
from orbit402.protocols import (
    HEADER_MPP_AUTHORIZATION,
    HEADER_X402_REQUIRED,
    HEADER_X402_SIGNATURE,
    encode_mpp_authorization,
    encode_x402_signature,
    parse_x402_required_header,
)
from orbit402.stellar_sac import (
    SettlementResult,
    VerifiedAuthEntry,
    build_sac_transfer_auth_entry,
    inspect_transfer_auth_entry,
)


class FakeSorobanBackend:
    """Deterministic in-memory Soroban SAC backend for fast offline integration testing."""

    def __init__(self, sponsor: str, treasury: str, agent: str) -> None:
        self.config = StellarConfig()
        self.ledger = 6_300_000
        self.balances: dict[str, int] = {
            sponsor: xlm_to_stroops("1000"),
            treasury: xlm_to_stroops("1000"),
            agent: xlm_to_stroops("1000"),
        }
        self.allowances: dict[tuple[str, str], tuple[int, int]] = {}
        self.push_txs: dict[str, SettlementResult] = {}
        self.approve_txs: dict[str, tuple[str, str, int, int, int]] = {}

    def get_latest_ledger(self) -> int:
        return self.ledger

    def get_balance_stroops(self, account_id: str) -> int:
        return self.balances.get(account_id, 0)

    def get_allowance_stroops(self, owner: str, spender: str) -> int:
        amt, exp = self.allowances.get((owner, spender), (0, 0))
        return amt if self.ledger <= exp else 0

    def verify_transfer_auth_entry(
        self,
        auth_entry_xdr: str,
        *,
        expected_sac: str,
        expected_recipient: str,
        expected_amount_stroops: int,
        current_ledger: int,
        max_ledger: int,
    ) -> VerifiedAuthEntry:
        return inspect_transfer_auth_entry(
            auth_entry_xdr,
            expected_sac=expected_sac,
            expected_recipient=expected_recipient,
            expected_amount_stroops=expected_amount_stroops,
            current_ledger=current_ledger,
            max_ledger=max_ledger,
        )

    def submit_sponsored_transfer(
        self, sponsor_kp: Keypair, verified_auth: VerifiedAuthEntry
    ) -> SettlementResult:
        self.ledger += 1
        self.balances[verified_auth.from_address] -= verified_auth.amount_stroops
        self.balances[verified_auth.to_address] += verified_auth.amount_stroops
        h = secrets.token_hex(32)
        return SettlementResult(
            tx_hash=h,
            ledger=self.ledger,
            sac_contract=verified_auth.contract_id,
            amount_stroops=verified_auth.amount_stroops,
            payer=verified_auth.from_address,
            recipient=verified_auth.to_address,
            sponsor=sponsor_kp.public_key,
            explorer_url=explorer_tx_url(h),
        )

    def submit_direct_transfer(
        self, agent_kp: Keypair, *, recipient: str, amount_stroops: int
    ) -> SettlementResult:
        self.ledger += 1
        self.balances[agent_kp.public_key] -= amount_stroops
        self.balances[recipient] += amount_stroops
        h = secrets.token_hex(32)
        res = SettlementResult(
            tx_hash=h,
            ledger=self.ledger,
            sac_contract=self.config.sac_contract_id,
            amount_stroops=amount_stroops,
            payer=agent_kp.public_key,
            recipient=recipient,
            sponsor=agent_kp.public_key,
            explorer_url=explorer_tx_url(h),
        )
        self.push_txs[h] = res
        return res

    def verify_push_transfer_tx(
        self,
        tx_hash: str,
        *,
        expected_sac: str,
        expected_recipient: str,
        min_amount_stroops: int,
        min_ledger: int,
    ) -> SettlementResult:
        res = self.push_txs.get(tx_hash)
        if not res or res.recipient != expected_recipient or res.amount_stroops < min_amount_stroops:
            raise ValueError("Invalid push tx")
        if res.ledger < min_ledger:
            raise ValueError("Stale push tx")
        return res

    def submit_approve(
        self, agent_kp: Keypair, *, spender: str, amount_stroops: int, expiration_ledger: int
    ) -> tuple[str, int]:
        self.ledger += 1
        self.allowances[(agent_kp.public_key, spender)] = (amount_stroops, expiration_ledger)
        h = secrets.token_hex(32)
        self.approve_txs[h] = (agent_kp.public_key, spender, amount_stroops, expiration_ledger, self.ledger)
        return h, self.ledger

    def verify_approve_tx(
        self,
        tx_hash: str,
        *,
        expected_sac: str,
        expected_owner: str,
        expected_spender: str,
        min_amount_stroops: int,
        min_expiration_ledger: int,
    ) -> int:
        rec = self.approve_txs.get(tx_hash)
        if not rec:
            raise ValueError("Unknown approve tx")
        owner, spender, amt, exp, ldg = rec
        if owner != expected_owner or spender != expected_spender or amt < min_amount_stroops or exp < min_expiration_ledger:
            raise ValueError("Approve mismatch")
        return ldg

    def submit_transfer_from(
        self, sponsor_kp: Keypair, *, owner: str, recipient: str, amount_stroops: int
    ) -> SettlementResult:
        self.ledger += 1
        amt, exp = self.allowances[(owner, sponsor_kp.public_key)]
        assert amt >= amount_stroops and self.ledger <= exp
        self.allowances[(owner, sponsor_kp.public_key)] = (amt - amount_stroops, exp)
        self.balances[owner] -= amount_stroops
        self.balances[recipient] += amount_stroops
        h = secrets.token_hex(32)
        return SettlementResult(
            tx_hash=h,
            ledger=self.ledger,
            sac_contract=self.config.sac_contract_id,
            amount_stroops=amount_stroops,
            payer=owner,
            recipient=recipient,
            sponsor=sponsor_kp.public_key,
            explorer_url=explorer_tx_url(h),
        )


def _make_harness():
    sponsor = Keypair.random()
    treasury = Keypair.random()
    agent_kp = Keypair.random()
    backend = FakeSorobanBackend(sponsor.public_key, treasury.public_key, agent_kp.public_key)
    gw = Orbit402Gateway(sponsor_kp=sponsor, treasury_pubkey=treasury.public_key, backend=backend)
    app = create_app(gw)
    client = TestClient(app)
    agent = Orbit402Agent(
        base_url="http://testserver",
        agent_kp=agent_kp,
        policy=AgentPolicy(allowed_recipients=frozenset({treasury.public_key})),
        sac_client=backend,  # type: ignore[arg-type]
        http_client=client,  # type: ignore[arg-type]
    )
    return agent, agent_kp, backend, client


def test_full_dual_protocol_and_session_lifecycle() -> None:
    agent, agent_kp, backend, client = _make_harness()

    # 1. x402 Pull (sponsored)
    r1, rec1 = agent.request_x402("GET", "/v1/oracle/ledger-intel")
    assert r1.status_code == 200
    assert rec1["protocol"] == "x402"
    assert rec1["mode"] == "pull-sponsored"

    # 2. MPP Charge Pull + Push
    r2, rec2 = agent.request_mpp_charge("POST", "/v1/tools/account-risk-check", mode="pull", json_body={"account": agent_kp.public_key})
    assert r2.status_code == 200 and rec2["protocol"] == "mpp" and rec2["mode"] == "pull-sponsored"

    r3, rec3 = agent.request_mpp_charge("GET", "/v1/oracle/ledger-intel", mode="push")
    assert r3.status_code == 200 and rec3["protocol"] == "mpp" and rec3["mode"] == "push"

    # 3. MPP Session (open -> 3 rapid calls -> settle)
    sess = agent.open_mpp_session(cap_stroops=xlm_to_stroops("1.0"), ttl_ledgers=200)
    for i in range(3):
        rv, recv = agent.call_in_session(sess, "GET", "/v1/tools/micro-quote", price_stroops=500_000)
        assert rv.status_code == 200
        assert recv["nonce"] == i + 1
    settled = agent.settle_mpp_session(sess)
    assert settled["status"] == "SETTLED"
    assert settled["cumulativeStroops"] == 1_500_000
    assert settled["settlementTxHash"]

    # 4. Policy Guard blocks 50 XLM trap
    with pytest.raises(PolicyViolationError) as exc:
        agent.request_x402("GET", "/v1/tools/expensive-trap")
    assert exc.value.rule == "MAX_PER_REQUEST"

    # 5. Explorer UI & status endpoint work
    assert client.get("/").status_code == 200
    st = client.get("/api/status").json()
    assert st["metrics"]["onChainSettlements"] == 4
    assert st["metrics"]["offChainSessionVouchers"] == 3
    assert st["metrics"]["policyBlocks"] == 1


def test_replay_attack_is_rejected_with_409() -> None:
    _, agent_kp, backend, client = _make_harness()
    r402 = client.get("/v1/oracle/ledger-intel", headers={"X-Payment-Protocol": "x402"})
    assert r402.status_code == 402
    ch = parse_x402_required_header(r402.headers[HEADER_X402_REQUIRED])
    xdr = build_sac_transfer_auth_entry(
        agent_kp,
        sac_contract=ch.sac_contract,
        recipient=ch.recipient,
        amount_stroops=ch.amount_stroops,
        valid_until_ledger=ch.max_ledger,
        network_passphrase=backend.config.network_passphrase,
    )
    sig_hdr = encode_x402_signature(
        challenge_id=ch.challenge_id,
        payer=agent_kp.public_key,
        auth_entry_xdr=xdr,
        network=ch.network,
    )
    first = client.get("/v1/oracle/ledger-intel", headers={HEADER_X402_SIGNATURE: sig_hdr})
    assert first.status_code == 200
    replay = client.get("/v1/oracle/ledger-intel", headers={HEADER_X402_SIGNATURE: sig_hdr})
    assert replay.status_code == 409


def test_session_voucher_bad_signature_and_expiry_rejected() -> None:
    agent, _, backend, client = _make_harness()
    sess = agent.open_mpp_session(cap_stroops=xlm_to_stroops("1.0"), ttl_ledgers=50)

    # Forged signature rejected with 409
    forged = encode_mpp_authorization(
        {
            "intent": "session",
            "sessionId": sess.session_id,
            "nonce": 1,
            "cumulativeStroops": 500_000,
            "signature": "AAAA" * 16,
        }
    )
    r_bad = client.get(
        "/v1/tools/micro-quote",
        headers={"X-Payment-Protocol": "mpp", HEADER_MPP_AUTHORIZATION: forged},
    )
    assert r_bad.status_code == 409

    # Valid call #1 succeeds
    r_ok, _ = agent.call_in_session(sess, "GET", "/v1/tools/micro-quote", price_stroops=500_000)
    assert r_ok.status_code == 200

    # Advance ledger past session expiry -> rejected with 402
    client.app.state.gateway.ledger_cache_ttl_sec = 0.0
    backend.ledger = sess.expiry_ledger + 10
    with pytest.raises(Exception):
        agent.call_in_session(sess, "GET", "/v1/tools/micro-quote", price_stroops=500_000)


def test_dashboard_xss_hardening_and_client_block_validation() -> None:
    _, _, _, client = _make_harness()

    # Dashboard HTML must avoid unsafe innerHTML sinks and enforce https-only explorer links
    html = client.get("/").text
    assert "innerHTML" not in html
    assert "textContent" in html
    assert 'parsed.protocol === "https:"' in html

    # Malformed payloads to /api/audit/client-block are cleanly rejected (400)
    assert client.post("/api/audit/client-block", json=["not-a-dict"]).status_code == 400

    # Untrusted XSS-like strings and oversized fields are safely accepted/bounded as plain data
    xss_payload = {
        "protocol": "x402",
        "resource": '<img src=x onerror="alert(1)">' + ("A" * 400),
        "rule": "<script>alert(1)</script>",
        "reason": '"><svg onload=alert(1)>',
        "amountStroops": "not-an-int",
    }
    resp = client.post("/api/audit/client-block", json=xss_payload)
    assert resp.status_code == 200
    events = client.get("/api/audit").json()["events"]
    assert len(events) == 1
    assert len(events[0]["resource"]) == 256
    assert events[0]["amountStroops"] == 0
