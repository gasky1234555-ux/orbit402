# Orbit402 — Demo Video Script & Storyboard (2 min 30 sec)

> **Note**: Per Stellar Hacks: Full Orbit rules, a demo video is **optional**, but strongly recommended to showcase **Working Product (30% of judging score & tie-breaker)**. This script is designed for a crisp **2:30 screen-recording** with zero slides-only fluff — 100% live terminal + live browser + live Stellar Expert Testnet proofs.

---

## Pre-Recording Checklist (30 seconds before hitting Record)
1. Terminal window A (left, 14pt monospace font): `cd project && source .venv/bin/activate`
2. Terminal window B (bottom-left): ready to run `python -m orbit402 serve --host 127.0.0.1 --port 8402`
3. Browser window (right): Tab 1 open to `http://127.0.0.1:8402` (Orbit402 Live Explorer), Tab 2 ready for Stellar Expert Testnet links.
4. Confirm `.testnet_keys.json` is NEVER opened on screen!

---

## Timeline & Storyboard

| Time | Visual / On-Screen Action | Narration (Voiceover) |
| --- | --- | --- |
| **0:00 – 0:20** | **Title Card / Split Screen**: Show Orbit402 Dashboard (`http://127.0.0.1:8402`) connected to `stellar:testnet` with live ledger ticking and XLM SAC contract ID visible. | "Hi judges! This is **Orbit402** — a dual-protocol **x402 + MPP** agentic payment gateway, gas-sponsored Soroban SAC facilitator, and Policy-Guarded Python wallet built natively for **Stellar**. Almost every AI agent stack runs in Python, yet agentic payments on Stellar have been TypeScript-only — and giving raw keys to autonomous agents is dangerous. Orbit402 solves both in one self-hosted Python package." |
| **0:20 – 0:45** | **Terminal A**: Run `pytest -v`. Highlight `9 passed` in ~7 seconds (including AuthEntry tamper rejection, Ed25519 voucher tamper rejection, Policy Guard tests, HTTP 409 replay defense, and XSS hardening). | "Before touching the network, let's verify our cryptographic and protocol guardrails. Nine automated tests cover x402 and RFC 7235 MPP codecs, strict XDR inspection of Soroban authorization entries, replay attack rejection with HTTP 409, local spending firewall rules, and dashboard XSS hardening." |
| **0:45 – 1:15** | **Terminal A**: Run `python -m orbit402 demo-e2e`. Zoom in on **Scenario 1 (x402 Pull Gas-Sponsored)** and **Scenario 2 (MPP Charge Pull)**. Highlight `Agent exact debit: 0.25 XLM (0.0 XLM gas paid by agent!)`. | "Now we're running all five scenarios live against **Stellar Testnet** (`soroban-testnet.stellar.org`). In Scenario 1, the agent hits a paid API, receives HTTP 402 with `PAYMENT-REQUIRED`, passes its local Policy Guard, and signs **only** a CAP-71-02 `SorobanAuthorizationEntry` — not a full transaction. Our built-in sponsor submits the SEP-41 SAC `transfer` and pays 100% of the network fee. Look at the debit: exactly `0.25 XLM`, zero gas paid by the agent. Scenario 2 executes the exact same flow over standard RFC 7235 MPP headers (`WWW-Authenticate: Payment` and `Authorization: Payment`)." |
| **1:15 – 1:45** | **Terminal A**: Highlight **Scenario 3 (MPP Push)** and **Scenario 4 (MPP Session)**: show `approve_tx`, then the 5 rapid calls printing `client_rtt=4.32–6.27 ms`, then 1 final `transfer_from` settlement tx for `0.25 XLM` (`0.75 XLM` remaining untouched in agent wallet). | "For high-frequency AI tool loops, 5-second ledger finality per call is too slow. In Scenario 4, the agent opens a non-custodial **MPP Session** with one on-chain SEP-41 `approve` for a 1 XLM cap. Then it streams five paid API calls using Ed25519 cumulative vouchers at **5.19 milliseconds average** — over **1,200x faster** than per-call on-chain settlement. When done, one single `transfer_from` settles the exact `0.25 XLM` used, and the unused `0.75 XLM` never leaves the agent's wallet." |
| **1:45 – 2:05** | **Terminal A**: Highlight **Scenario 5 (Policy Guard Firewall)** blocking `/v1/tools/expensive-trap` (`50.0 XLM` vs `2.0 XLM` cap → `BLOCKED locally before signing! Agent funds lost: 0.0 XLM`) and the final exact reconciliation (`Treasury net received: +0.85 XLM`). | "Finally, Scenario 5 tests a rogue or prompt-injected endpoint demanding 50 XLM. Orbit402's **Policy Guard** intercepts the 402 challenge locally before any signature is created — zero funds lost. Across all five live Testnet scenarios, our Treasury reconciles to the exact stroop: `+0.85 XLM`." |
| **2:05 – 2:30** | **Browser**: Click a live transaction hash in the Orbit402 Explorer UI (or open the Stellar Expert Testnet link `https://stellar.expert/explorer/testnet/tx/1abe8161...`) showing real Soroban SAC `transfer` confirmation on Stellar Testnet. | "Every single transaction is live and verifiable on Stellar Expert Testnet — zero mocks, zero external facilitator lock-in, and ready for any Python AI agent to drop in today. Thanks for watching Orbit402!" |
