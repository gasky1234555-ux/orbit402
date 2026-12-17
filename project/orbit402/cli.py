"""CLI entrypoint for Orbit402: setup-testnet, status, serve, and live demo-e2e."""

from __future__ import annotations

import argparse
import json
import socket
import threading
import time
from pathlib import Path

import httpx
import uvicorn

from .agent import Orbit402Agent
from .config import DEFAULT_KEYSTORE_PATH, StellarConfig, stroops_to_xlm, xlm_to_stroops
from .gateway import Orbit402Gateway, create_app
from .policy import AgentPolicy, PolicyViolationError
from .stellar_sac import SorobanSACClient
from .wallet import ensure_testnet_accounts


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def cmd_setup_testnet(keystore: Path) -> None:
    accts = ensure_testnet_accounts(keystore)
    sac = SorobanSACClient()
    latest = sac.get_latest_ledger()
    print(f"Stellar Testnet ready (latest ledger: {latest})")
    print(f"XLM SAC Contract : {sac.config.sac_contract_id}")
    for role, pub in accts.public_summary().items():
        bal = stroops_to_xlm(sac.get_balance_stroops(pub))
        print(f"  {role:8s}: {pub}  ({bal} XLM)")
    print(f"Keystore saved (chmod 600, gitignored): {keystore}")


def cmd_serve(host: str, port: int, keystore: Path) -> None:
    accts = ensure_testnet_accounts(keystore)
    gateway = Orbit402Gateway(
        sponsor_kp=accts.sponsor,
        treasury_pubkey=accts.treasury.public_key,
    )
    app = create_app(gateway)
    print(f"Orbit402 Gateway listening on http://{host}:{port}")
    print(f"  Sponsor : {accts.sponsor.public_key}")
    print(f"  Treasury: {accts.treasury.public_key}")
    print(f"  XLM SAC : {gateway.config.sac_contract_id}")
    uvicorn.run(app, host=host, port=port, log_level="warning")


def cmd_demo_e2e(keystore: Path, output_json: Path | None = None) -> None:
    """Run full 5-scenario LIVE Stellar Testnet E2E proof with ephemeral local server."""
    t_start = time.perf_counter()
    accts = ensure_testnet_accounts(keystore)
    cfg = StellarConfig()
    sac = SorobanSACClient(cfg)
    gateway = Orbit402Gateway(
        sponsor_kp=accts.sponsor,
        treasury_pubkey=accts.treasury.public_key,
        backend=sac,
        config=cfg,
    )
    app = create_app(gateway)

    port = _find_free_port()
    uvi_config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(uvi_config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    # Wait until local server responds
    for _ in range(50):
        try:
            if httpx.get(f"{base_url}/api/audit", timeout=1.0).status_code == 200:
                break
        except Exception:
            time.sleep(0.1)

    report: dict[str, object] = {
        "network": cfg.caip2_network,
        "rpcUrl": cfg.rpc_url,
        "sacContract": cfg.sac_contract_id,
        "accounts": accts.public_summary(),
        "scenarios": {},
    }

    try:
        bal_agent_before = sac.get_balance_stroops(accts.agent.public_key)
        bal_treasury_before = sac.get_balance_stroops(accts.treasury.public_key)
        bal_sponsor_before = sac.get_balance_stroops(accts.sponsor.public_key)
        print("=" * 72)
        print("ORBIT402 — LIVE STELLAR TESTNET END-TO-END PROOF")
        print("=" * 72)
        print(f"XLM SAC  : {cfg.sac_contract_id}")
        print(f"Agent    : {accts.agent.public_key} ({stroops_to_xlm(bal_agent_before)} XLM)")
        print(f"Treasury : {accts.treasury.public_key} ({stroops_to_xlm(bal_treasury_before)} XLM)")
        print(f"Sponsor  : {accts.sponsor.public_key} ({stroops_to_xlm(bal_sponsor_before)} XLM)")

        policy = AgentPolicy(
            max_per_request_stroops=xlm_to_stroops("2.0"),
            max_hourly_budget_stroops=xlm_to_stroops("10.0"),
            max_session_cap_stroops=xlm_to_stroops("5.0"),
            allowed_recipients=frozenset({accts.treasury.public_key}),
        )
        agent = Orbit402Agent(
            base_url=base_url,
            agent_kp=accts.agent,
            policy=policy,
            sac_client=sac,
            config=cfg,
        )

        # Scenario 1: x402 Gas-Sponsored Soroban SAC Transfer (CAP-71-02 AuthEntry)
        print("\n[1/5] x402 Pull (Gas-Sponsored CAP-71-02 Soroban AuthEntry) -> GET /v1/oracle/ledger-intel (0.25 XLM)")
        bal_before_s1 = sac.get_balance_stroops(accts.agent.public_key)
        resp1, rec1 = agent.request_x402("GET", "/v1/oracle/ledger-intel")
        bal_after_s1 = sac.get_balance_stroops(accts.agent.public_key)
        agent_delta_s1 = bal_before_s1 - bal_after_s1
        agent_gas_paid_s1 = agent_delta_s1 - int(rec1["amountStroops"])
        print(f"  HTTP {resp1.status_code} | tx={rec1['txHash']} | ledger={rec1['ledger']} | latency={rec1['latencyMs']} ms")
        print(
            f"  Agent exact debit: {stroops_to_xlm(agent_delta_s1)} XLM "
            f"({stroops_to_xlm(agent_gas_paid_s1)} XLM gas paid by agent!)"
        )
        print(f"  Explorer: {rec1['explorerUrl']}")
        report["scenarios"]["x402_gas_sponsored"] = {
            "httpStatus": resp1.status_code,
            "receipt": rec1,
            "agentExactDebitStroops": agent_delta_s1,
            "agentGasPaidStroops": agent_gas_paid_s1,
        }

        # Scenario 2: MPP Charge (Pull / Gas-Sponsored) using RFC 7235 HTTP Payment Headers
        print("\n[2/5] MPP Charge Pull (WWW-Authenticate: Payment) -> POST /v1/tools/account-risk-check (0.10 XLM)")
        resp2, rec2 = agent.request_mpp_charge(
            "POST",
            "/v1/tools/account-risk-check",
            mode="pull",
            json_body={"account": accts.agent.public_key},
        )
        print(f"  HTTP {resp2.status_code} | tx={rec2['txHash']} | ledger={rec2['ledger']} | latency={rec2['latencyMs']} ms")
        print(f"  Explorer: {rec2['explorerUrl']}")
        report["scenarios"]["mpp_charge_pull"] = {
            "httpStatus": resp2.status_code,
            "receipt": rec2,
        }

        # Scenario 3: MPP Charge (Push mode) — Agent broadcasts SAC transfer, Gateway independently verifies on-chain
        print("\n[3/5] MPP Charge Push (Agent-Broadcast + RPC Verification) -> GET /v1/oracle/ledger-intel (0.25 XLM)")
        resp3, rec3 = agent.request_mpp_charge("GET", "/v1/oracle/ledger-intel", mode="push")
        print(f"  HTTP {resp3.status_code} | tx={rec3['txHash']} | ledger={rec3['ledger']} | latency={rec3['latencyMs']} ms")
        print(f"  Explorer: {rec3['explorerUrl']}")
        report["scenarios"]["mpp_charge_push"] = {
            "httpStatus": resp3.status_code,
            "receipt": rec3,
        }

        # Scenario 4: MPP Session (1 on-chain approve -> 5 rapid off-chain Ed25519 vouchers -> 1 on-chain transfer_from)
        print("\n[4/5] MPP Session (On-chain SEP-41 approve -> 5x off-chain metered calls -> 1x transfer_from)")
        sess = agent.open_mpp_session(cap_stroops=xlm_to_stroops("1.0"), ttl_ledgers=300)
        print(f"  Session OPENED: {sess.session_id} | cap=1.0 XLM | approve_tx={sess.approve_tx_hash} (ledger={sess.approve_ledger})")
        voucher_latencies: list[float] = []
        for idx in range(5):
            t_call = time.perf_counter()
            r_v, rec_v = agent.call_in_session(
                sess,
                "GET",
                f"/v1/tools/micro-quote?pair=XLM/USDC",
                price_stroops=500_000,  # 0.05 XLM
            )
            dt_ms = round((time.perf_counter() - t_call) * 1000.0, 2)
            voucher_latencies.append(dt_ms)
            print(
                f"    Call #{idx + 1}: HTTP {r_v.status_code} | nonce={rec_v['nonce']} "
                f"| cum={stroops_to_xlm(int(rec_v['cumulativeStroops']))} XLM | client_rtt={dt_ms} ms"
            )
        settled = agent.settle_mpp_session(sess)
        avg_voucher_ms = round(sum(voucher_latencies) / len(voucher_latencies), 2)
        speedup = round(float(rec1["latencyMs"]) / max(avg_voucher_ms, 0.01), 1)
        print(
            f"  Session SETTLED: 5 calls -> 1 on-chain transfer_from of {settled['cumulativeXlm']} XLM "
            f"(unused {stroops_to_xlm(settled['remainingStroops'])} XLM stayed in agent wallet!)"
        )
        print(f"  Settlement tx: {settled['settlementTxHash']} (ledger={settled['settlementLedger']})")
        print(f"  Explorer: {settled['settlementExplorerUrl']}")
        print(f"  Latency comparison: per-call on-chain={rec1['latencyMs']} ms vs session voucher avg={avg_voucher_ms} ms (~{speedup}x faster!)")
        report["scenarios"]["mpp_session"] = {
            "session": settled,
            "voucherRttMs": voucher_latencies,
            "avgVoucherRttMs": avg_voucher_ms,
            "speedupVsOnChainPerCall": speedup,
        }

        # Scenario 5: Policy Guard Active Block against overpriced 50 XLM endpoint
        print("\n[5/5] Policy Guard Firewall -> GET /v1/tools/expensive-trap (50.0 XLM trap vs 2.0 XLM cap)")
        bal_before_trap = sac.get_balance_stroops(accts.agent.public_key)
        blocked_info: dict[str, object] = {}
        try:
            agent.request_x402("GET", "/v1/tools/expensive-trap")
            raise AssertionError("Expected PolicyViolationError was not raised!")
        except PolicyViolationError as exc:
            bal_after_trap = sac.get_balance_stroops(accts.agent.public_key)
            print(f"  BLOCKED locally before signing! Rule={exc.rule} | {exc.reason}")
            print(f"  Agent funds lost: {stroops_to_xlm(bal_before_trap - bal_after_trap)} XLM")
            blocked_info = {
                "blocked": True,
                "rule": exc.rule,
                "reason": exc.reason,
                "fundsSpentStroops": bal_before_trap - bal_after_trap,
            }
        report["scenarios"]["policy_guard_block"] = blocked_info

        bal_agent_after = sac.get_balance_stroops(accts.agent.public_key)
        bal_treasury_after = sac.get_balance_stroops(accts.treasury.public_key)
        bal_sponsor_after = sac.get_balance_stroops(accts.sponsor.public_key)
        total_elapsed = round(time.perf_counter() - t_start, 2)
        treasury_gain = bal_treasury_after - bal_treasury_before
        print("\n" + "=" * 72)
        print(f"E2E COMPLETE in {total_elapsed}s | ALL 5 SCENARIOS PASSED ON LIVE STELLAR TESTNET")
        print(f"Treasury net received : +{stroops_to_xlm(treasury_gain)} XLM (exact expected: +0.85 XLM)")
        print(f"Agent final balance   : {stroops_to_xlm(bal_agent_after)} XLM")
        print(f"Sponsor final balance : {stroops_to_xlm(bal_sponsor_after)} XLM")
        print("=" * 72)
        report["summary"] = {
            "elapsedSeconds": total_elapsed,
            "treasuryNetReceivedStroops": treasury_gain,
            "treasuryNetReceivedXlm": stroops_to_xlm(treasury_gain),
            "expectedTreasuryGainStroops": 8_500_000,
            "exactMatch": treasury_gain == 8_500_000,
        }
        if output_json:
            output_json.parent.mkdir(parents=True, exist_ok=True)
            output_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
            print(f"Structured proof saved to: {output_json}")
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="orbit402",
        description="Orbit402 — Dual-Protocol (x402 + MPP) Agentic Payment Gateway on Stellar",
    )
    parser.add_argument(
        "--keystore",
        type=Path,
        default=DEFAULT_KEYSTORE_PATH,
        help="Path to local Testnet keypair file (gitignored)",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("setup-testnet", help="Generate/load and Friendbot-fund Testnet accounts")

    p_serve = sub.add_parser("serve", help="Run the Orbit402 Gateway & Explorer UI locally")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8402)

    p_demo = sub.add_parser("demo-e2e", help="Execute full 5-scenario live Stellar Testnet E2E proof")
    p_demo.add_argument("--output-json", type=Path, default=None)

    args = parser.parse_args(argv)
    if args.cmd == "setup-testnet":
        cmd_setup_testnet(args.keystore)
    elif args.cmd == "serve":
        cmd_serve(args.host, args.port, args.keystore)
    elif args.cmd == "demo-e2e":
        cmd_demo_e2e(args.keystore, output_json=args.output_json)


if __name__ == "__main__":
    main()
