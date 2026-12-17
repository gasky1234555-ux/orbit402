"""Offline unit tests for Orbit402 protocols, voucher crypto, auth entry validation, and Policy Guard."""

from __future__ import annotations

import pytest
from stellar_sdk import Keypair

from orbit402.config import NATIVE_XLM_TESTNET_SAC, TESTNET_CAIP2, TESTNET_PASSPHRASE, stroops_to_xlm, xlm_to_stroops
from orbit402.crypto import sign_session_voucher, verify_session_voucher
from orbit402.policy import AgentPolicy, PolicyGuard, PolicyViolationError
from orbit402.protocols import (
    PaymentChallenge,
    decode_mpp_authorization,
    decode_receipt_header,
    decode_x402_signature,
    encode_mpp_authorization,
    encode_receipt_header,
    encode_x402_signature,
    parse_mpp_www_authenticate,
    parse_x402_required_header,
)
from orbit402.stellar_sac import build_sac_transfer_auth_entry, inspect_transfer_auth_entry


def test_stroops_conversion_exact() -> None:
    assert xlm_to_stroops("0.25") == 2_500_000
    assert xlm_to_stroops("1.0") == 10_000_000
    assert stroops_to_xlm(2_500_000) == "0.25"
    assert stroops_to_xlm(10_000_000) == "1.0"
    with pytest.raises(ValueError):
        xlm_to_stroops("-1")


def test_x402_and_mpp_header_roundtrip() -> None:
    ch = PaymentChallenge(
        challenge_id="orb_test123",
        protocol="x402",
        intent="charge",
        network=TESTNET_CAIP2,
        asset_code="XLM",
        sac_contract=NATIVE_XLM_TESTNET_SAC,
        recipient=Keypair.random().public_key,
        sponsor=Keypair.random().public_key,
        amount_stroops=2_500_000,
        created_ledger=6_000_000,
        max_ledger=6_000_024,
        resource="/v1/oracle/ledger-intel",
    )
    parsed_x402 = parse_x402_required_header(ch.to_x402_header())
    assert parsed_x402.challenge_id == ch.challenge_id
    assert parsed_x402.amount_stroops == 2_500_000
    assert parsed_x402.sac_contract == NATIVE_XLM_TESTNET_SAC

    mpp_hdr = ch.to_mpp_www_authenticate()
    assert mpp_hdr.startswith('Payment id="orb_test123"')
    parsed_mpp = parse_mpp_www_authenticate(mpp_hdr)
    assert parsed_mpp.challenge_id == ch.challenge_id
    assert parsed_mpp.recipient == ch.recipient
    assert parsed_mpp.amount_stroops == 2_500_000

    sig_hdr = encode_x402_signature(
        challenge_id="orb_test123", payer="GABC", auth_entry_xdr="AAAA", network=TESTNET_CAIP2
    )
    assert decode_x402_signature(sig_hdr)["payload"]["authEntryXdr"] == "AAAA"

    mpp_auth = encode_mpp_authorization({"intent": "charge", "mode": "pull", "challengeId": "orb_test123"})
    assert decode_mpp_authorization(mpp_auth)["challengeId"] == "orb_test123"

    rcpt = encode_receipt_header({"status": "settled", "txHash": "deadbeef"})
    assert decode_receipt_header(rcpt)["txHash"] == "deadbeef"


def test_ed25519_session_voucher_tamper_resistance() -> None:
    kp = Keypair.random()
    recipient = Keypair.random().public_key
    sig = sign_session_voucher(
        kp,
        session_id="sess_01",
        nonce=1,
        cumulative_stroops=500_000,
        sac_contract=NATIVE_XLM_TESTNET_SAC,
        recipient=recipient,
        expiry_ledger=6_500_000,
    )
    assert verify_session_voucher(
        kp.public_key,
        sig,
        session_id="sess_01",
        nonce=1,
        cumulative_stroops=500_000,
        sac_contract=NATIVE_XLM_TESTNET_SAC,
        recipient=recipient,
        expiry_ledger=6_500_000,
    )
    # Tampered amount must fail
    assert not verify_session_voucher(
        kp.public_key,
        sig,
        session_id="sess_01",
        nonce=1,
        cumulative_stroops=999_999,
        sac_contract=NATIVE_XLM_TESTNET_SAC,
        recipient=recipient,
        expiry_ledger=6_500_000,
    )
    # Wrong signer pubkey must fail
    assert not verify_session_voucher(
        Keypair.random().public_key,
        sig,
        session_id="sess_01",
        nonce=1,
        cumulative_stroops=500_000,
        sac_contract=NATIVE_XLM_TESTNET_SAC,
        recipient=recipient,
        expiry_ledger=6_500_000,
    )


def test_soroban_auth_entry_inspection_detects_tampering() -> None:
    agent = Keypair.random()
    treasury = Keypair.random().public_key
    attacker = Keypair.random().public_key
    xdr = build_sac_transfer_auth_entry(
        agent,
        sac_contract=NATIVE_XLM_TESTNET_SAC,
        recipient=treasury,
        amount_stroops=2_500_000,
        valid_until_ledger=6_000_020,
        network_passphrase=TESTNET_PASSPHRASE,
    )
    verified = inspect_transfer_auth_entry(
        xdr,
        expected_sac=NATIVE_XLM_TESTNET_SAC,
        expected_recipient=treasury,
        expected_amount_stroops=2_500_000,
        current_ledger=6_000_000,
        max_ledger=6_000_024,
    )
    assert verified.signer_address == agent.public_key
    assert verified.amount_stroops == 2_500_000

    # Wrong recipient must be rejected
    with pytest.raises(ValueError, match="Recipient mismatch"):
        inspect_transfer_auth_entry(
            xdr,
            expected_sac=NATIVE_XLM_TESTNET_SAC,
            expected_recipient=attacker,
            expected_amount_stroops=2_500_000,
            current_ledger=6_000_000,
            max_ledger=6_000_024,
        )

    # Wrong amount must be rejected
    with pytest.raises(ValueError, match="Amount mismatch"):
        inspect_transfer_auth_entry(
            xdr,
            expected_sac=NATIVE_XLM_TESTNET_SAC,
            expected_recipient=treasury,
            expected_amount_stroops=5_000_000,
            current_ledger=6_000_000,
            max_ledger=6_000_024,
        )

    # Expired auth entry must be rejected
    with pytest.raises(ValueError, match="expired"):
        inspect_transfer_auth_entry(
            xdr,
            expected_sac=NATIVE_XLM_TESTNET_SAC,
            expected_recipient=treasury,
            expected_amount_stroops=2_500_000,
            current_ledger=6_000_025,
            max_ledger=6_000_030,
        )


def test_policy_guard_enforces_caps_and_allowlists() -> None:
    treasury = Keypair.random().public_key
    rogue = Keypair.random().public_key
    guard = PolicyGuard(
        AgentPolicy(
            max_per_request_stroops=20_000_000,
            max_hourly_budget_stroops=30_000_000,
            allowed_recipients=frozenset({treasury}),
        )
    )
    ok_ch = PaymentChallenge(
        challenge_id="c1",
        protocol="x402",
        intent="charge",
        network=TESTNET_CAIP2,
        asset_code="XLM",
        sac_contract=NATIVE_XLM_TESTNET_SAC,
        recipient=treasury,
        sponsor=treasury,
        amount_stroops=20_000_000,
        created_ledger=100,
        max_ledger=120,
        resource="/v1/test",
    )
    guard.evaluate_challenge(ok_ch, current_ledger=100)
    guard.record_spend(20_000_000)

    # Second 20 XLM call exceeds 30 XLM rolling hourly budget
    with pytest.raises(PolicyViolationError) as exc_info:
        guard.evaluate_challenge(ok_ch, current_ledger=101)
    assert exc_info.value.rule == "MAX_HOURLY_BUDGET"

    # Rogue recipient blocked
    rogue_ch = PaymentChallenge(
        challenge_id="c2",
        protocol="x402",
        intent="charge",
        network=TESTNET_CAIP2,
        asset_code="XLM",
        sac_contract=NATIVE_XLM_TESTNET_SAC,
        recipient=rogue,
        sponsor=treasury,
        amount_stroops=1_000_000,
        created_ledger=100,
        max_ledger=120,
        resource="/v1/test",
    )
    with pytest.raises(PolicyViolationError) as exc_info2:
        guard.evaluate_challenge(rogue_ch, current_ledger=100)
    assert exc_info2.value.rule == "ALLOWED_RECIPIENT"
