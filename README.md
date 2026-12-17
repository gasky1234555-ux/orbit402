# Orbit402 — Dual-Protocol (x402 + MPP) Agentic Payment Gateway & Policy-Guarded Python Wallet on Stellar

> **Built for Stellar Hacks: Full Orbit ("The '26 Mixtape")**  
> Bringing **gas-sponsored x402**, **Machine Payments Protocol (MPP) Charge & Session channels**, and a **local Spending Firewall (Policy Guard)** natively to the **Python AI Agent ecosystem** on **Stellar Soroban SEP-41 Stellar Asset Contracts (SAC)**.

---

## Why Orbit402?

Almost every production AI agent framework (LangChain, AutoGen, CrewAI, MCP tool servers, quantitative bots) is written in **Python**, yet existing agentic payment tooling on Stellar (`@stellar/mpp`, `@x402/stellar`) is TypeScript/Node.js-only — and autonomous agents given raw signing keys face catastrophic prompt-injection / runaway-spend risks.

**Orbit402** closes both gaps in one lean, self-hosted, zero-third-party-facilitator Python package:

1. **Dual-Protocol HTTP 402 Gateway (`x402` + `MPP`)**: Serves the same paid API endpoints over both **x402** (`PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE`) and **MPP** (`WWW-Authenticate: Payment` / `Authorization: Payment` / `Payment-Receipt`).
2. **True Gas-Sponsored Soroban SAC Pull Flow (CAP-71-02)**: Agents sign **only** a bounded `SorobanAuthorizationEntry` (`SOROBAN_CREDENTIALS_ADDRESS_V2`) for SEP-41 `transfer()`. The gateway's built-in sponsor broadcasts the transaction and pays 100% of inclusion & Soroban resource fees — **0.0 XLM gas spent by the agent**.
3. **High-Frequency MPP Sessions (`approve` → Ed25519 Vouchers → `transfer_from`)**: Agents open a non-custodial bounded allowance via 1 on-chain SEP-41 `approve()` tx, stream metered API calls in **~5 ms per call** using off-chain Ed25519 cumulative vouchers (**~1,200x faster** than per-call on-chain finality), and settle only exact metered usage in 1 final `transfer_from()` tx — unused funds never leave the agent's wallet.
4. **Agent Policy Guard Firewall**: Enforces deterministic local spending guardrails **before signing** (per-request cap, rolling 1-hour budget, session cap, recipient allowlist, SAC contract allowlist, expiry window sanity check). Overpriced or rogue 402 endpoints are blocked locally with **0 stroops spent**.
5. **Replay & Tamper Defense + Live Explorer UI**: Strict XDR dissection of `SorobanAuthorizationEntry` (verifies contract ID, `transfer` selector, `from`, `to`, exact `amount`, empty `sub_invocations`, expiry ledger), single-use challenges/nonces/tx hashes (`HTTP 409`), and a zero-build live Web Explorer dashboard (`GET /`).

---

## Architecture

```
+---------------------------+        1. HTTP GET / POST         +--------------------------------------+
|   Python AI Agent Client  | --------------------------------> |        Orbit402 FastAPI Gateway      |
|  (Orbit402Agent SDK/CLI)  |                                   |  (Dual-Protocol x402 + MPP Engine)   |
|                           | <---- 2. HTTP 402 Challenge ----- |  - PAYMENT-REQUIRED (x402 v2)        |
|  +---------------------+  |       (x402 or WWW-Authenticate)  |  - WWW-Authenticate: Payment (MPP)   |
|  | Policy Guard        |  |                                   +------------------+-------------------+
|  | - Max per-call cap  |  |        3. Signed Credential                          |
|  | - Rolling 1h budget |  | -------------------------------->                    v
|  | - Recipient/SAC list|  |   (CAP-71-02 AuthEntry / Push Tx  +--------------------------------------+
|  | - Blocks rogue 402s |  |    / Ed25519 Session Voucher)     |  Self-Hosted Soroban SAC Facilitator |
|  +---------------------+  |                                   |  - Strict XDR AuthEntry Inspection   |
|                           | <---- 4. HTTP 200 + Receipt ----- |  - Replay / Nonce / Allowance Guard  |
+---------------------------+  (PAYMENT-RESPONSE /              |  - Fee-Sponsored TX Submission       |
                                Payment-Receipt + txHash)       +------------------+-------------------+
                                                                                   |
                                                                                   v
                                                                +--------------------------------------+
                                                                |      Stellar Testnet Soroban RPC     |
                                                                |  Native XLM SEP-41 SAC Contract:     |
                                                                |  CDLZFC3SYJYDZT7K67VZ75HPJVIEUV...   |
                                                                |  - transfer (gas-sponsored / push)   |
                                                                |  - approve / allowance / transfer_from|
                                                                +--------------------------------------+
```

---

## Project Layout

```text
project/
├── orbit402/
│   ├── config.py        # Stellar Testnet config, exact Decimal stroops math, XLM SAC ID
│   ├── crypto.py        # Base64url JSON & domain-separated Ed25519 session voucher signing/verification
│   ├── protocols.py     # x402 v2 & RFC 7235 MPP challenge/credential/receipt codecs
│   ├── policy.py        # Agent Policy Guard Firewall & structured ALLOW/BLOCK audit log
│   ├── stellar_sac.py   # Soroban RPC + SEP-41 SAC engine (CAP-71-02 AuthEntry, transfer, approve, allowance, transfer_from)
│   ├── wallet.py        # Friendbot Testnet account provisioning (local .testnet_keys.json, chmod 600, gitignored)
│   ├── gateway.py       # FastAPI Dual-Protocol Gateway, Session Manager, Paid AI Tool Endpoints, Explorer API
│   ├── agent.py         # Autonomous Python Agent Client (transparent 402 auto-negotiation)
│   ├── dashboard.html   # Zero-build live Agentic Payments Explorer UI (served at GET /)
│   └── cli.py           # CLI: setup-testnet, serve, demo-e2e
├── tests/
│   ├── test_protocols_policy.py  # Offline unit tests (codecs, crypto, AuthEntry tampering, Policy Guard)
│   └── test_gateway_mocked.py    # FastAPI integration tests (x402, MPP Charge/Session, replay 409, expiry)
├── requirements.txt
└── pyproject.toml
```

---

## Quick Start (Reproducible on Stellar Testnet)

### Prerequisites
- Python **3.11+** (tested on Python 3.12.3, Linux)
- Internet access to Stellar Testnet (`https://soroban-testnet.stellar.org` and `https://friendbot.stellar.org`)

### 1. Install Dependencies
```bash
cd project
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Provision & Fund Stellar Testnet Accounts (Friendbot)
```bash
python -m orbit402 setup-testnet
```
Creates three local Stellar Testnet accounts (`sponsor`, `treasury`, `agent`), funds them via public Friendbot, and stores secrets strictly in `project/.testnet_keys.json` (`chmod 600`, excluded by `.gitignore`).

### 3. Run the Offline Unit & Integration Test Suite
```bash
pytest -v
```
Expected: **9 passed** (protocol round-trips, Ed25519 voucher tamper rejection, Soroban AuthEntry tamper rejection, Policy Guard enforcement, full dual-protocol ASGI lifecycle, HTTP 409 replay defense, expired session rejection, and dashboard XSS hardening).

### 4. Run the Live 5-Scenario Stellar Testnet End-to-End Proof
```bash
python -m orbit402 demo-e2e --output-json ../logs/testnet_e2e_proof.json
```
Automatically launches an ephemeral local Orbit402 gateway, executes all 5 live Stellar Testnet scenarios, asserts exact stroop-level settlement balances, and cleanly shuts down the local server on exit.

### 5. Launch the Interactive Gateway & Explorer Dashboard
```bash
python -m orbit402 serve --host 127.0.0.1 --port 8402
```
Open `http://127.0.0.1:8402` in your browser to inspect live ledger status, Sponsor/Treasury balances, MPP Sessions, and clickable Stellar Expert Testnet transaction proofs.

---

## Verified Live Stellar Testnet Results

Executed on **2026-12-17 UTC** against `https://soroban-testnet.stellar.org` using the official **Native XLM SEP-41 Stellar Asset Contract**:
- **Network**: `stellar:testnet` (`Test SDF Network ; September 2015`)
- **XLM SAC Contract**: `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`
- **Testnet Sponsor**: `GAZA4DA53UP3NZDVV56QLNUYC2KNT63PHXUX74PSBDK5RRM7VRVZHU3X`
- **Testnet Treasury**: `GATGXNJDBMD632LAIKP6WBWE36HSLUVSX2AJEFFWAKAHMTIQRIGIXUQZ`
- **Testnet Agent**: `GD7F3FGMWGR5PY3QMAACBJPY3BGH75PQ5KXZ43N5QSDCISI7HZ6AQ3SS`

| # | Scenario | Protocol / Mechanism | Amount | Measured Latency | Testnet Ledger | Verifiable Stellar Expert Proof |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | **x402 Pull (Gas-Sponsored)** | `PAYMENT-REQUIRED` → CAP-71-02 `SorobanAuthorizationEntry` → Sponsor `transfer()` (**0.0 XLM gas paid by agent**) | `0.25 XLM` | `6,287.62 ms` | `6299183` | [`1abe8161…95700b`](https://stellar.expert/explorer/testnet/tx/1abe8161b55a6c6ede5a4cb03257488814d611d86c44a0e0be775e8f6d95700b) |
| 2 | **MPP Charge Pull (Sponsored)** | `WWW-Authenticate: Payment` → `Authorization: Payment` (`mode=pull`) → Sponsor `transfer()` | `0.10 XLM` | `4,525.51 ms` | `6299185` | [`1d5ccffc…308d9b6`](https://stellar.expert/explorer/testnet/tx/1d5ccffc5ed387b2207d19b41b57b2f1983bab7e155819f2067bdb019308d9b6) |
| 3 | **MPP Charge Push (RPC Verified)** | Agent broadcasts SAC `transfer()`, Gateway verifies finality & XDR args via `getTransaction` | `0.25 XLM` | `943.46 ms` | `6299186` | [`bf6ddd68…d3ac491`](https://stellar.expert/explorer/testnet/tx/bf6ddd684bdcd805a5a69ed5d17887ded1fab040e0dd5df64ece3ed28d3ac491) |
| 4a | **MPP Session Open** | On-chain SEP-41 `approve(agent, sponsor, 1.0 XLM, exp)` | `1.0 XLM cap` | On-chain | `6299188` | [`97be2672…c5c180a`](https://stellar.expert/explorer/testnet/tx/97be26728fd6c26ffbdf8471e9d549a09e5b9b654825ce669c97a791cc5c180a) |
| 4b | **MPP Session Metered Calls (5×)** | 5 rapid calls (`0.05 XLM` each) via Ed25519 cumulative vouchers | `0.25 XLM total` | **`5.19 ms` avg** (`4.32–6.27 ms`) | Off-chain | **~1,211.5× faster** than per-call on-chain settlement |
| 4c | **MPP Session Settle** | 1 on-chain SEP-41 `transfer_from()` for exact `0.25 XLM` (`0.75 XLM` stayed in agent wallet) | `0.25 XLM` | On-chain | `6299190` | [`2b901671…0b11381`](https://stellar.expert/explorer/testnet/tx/2b90167161b756244bf760220cb4c0088943e768963c23695bebf8c880b11381) |
| 5 | **Policy Guard Active Block** | Overpriced `50.0 XLM` trap vs `2.0 XLM` local cap (`MAX_PER_REQUEST`) | **`0.0 XLM`** | Local (<1 ms) | Blocked | Zero signature emitted, zero funds lost |

- **Exact Treasury Reconciliation**: `+0.85 XLM` (`8,500,000` stroops) net received across all 5 scenarios (`0.25 + 0.10 + 0.25 + 0.25 = 0.85 XLM`, exact match).
- Full raw logs and JSON proofs are archived in `logs/pytest.log`, `logs/testnet_e2e.log`, and `logs/testnet_e2e_proof.json`.

---

## Scope & Transparency Notes

- **Testnet Deployment**: Currently runs on **Stellar Testnet** using the official Native XLM SEP-41 SAC (`CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`). Switching to Testnet/Mainnet USDC SAC requires only changing `sac_contract_id` and `network_passphrase` in `StellarConfig` (not deployed to Mainnet).
- **In-Memory Gateway State**: Challenge, replay, and MPP session registries are currently stored in-memory with `RLock` thread safety for zero-config local execution; production multi-replica deployments should back these maps with Redis/PostgreSQL.
- **MPP Session Dispute Model**: Sessions leverage native SEP-41 `approve`/`transfer_from` allowances with bounded `expiration_ledger`, so funds stay non-custodial in the agent's account and the server can never pull above the approved cap or after expiry; off-chain vouchers provide cryptographic billing proof between agent and server.

---

## License

MIT — see [LICENSE](LICENSE).
