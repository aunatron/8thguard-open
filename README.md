<p>
  <a href="https://8thguard.com">
    <img src="https://8thguard.com/brand/8thguard-app-icon.svg" alt="8thGuard" width="48" height="48" />
  </a>
</p>

# 8thGuard Open Verification Toolkit

Public extraction of **8thGuard**'s standalone verification packages, read-only multi-chain observation adapters, opaque commitment contract, and synthetic emerging-market benchmark Field Notes, built and actively maintained by **Aunatron Systems Limited**.

* **Website:** https://8thguard.com
* **Live Browser Verifier:** https://8thguard.com/verify#agent-receipts
* **Academy & Field Notes:** https://academy.8thguard.com/commons
* **Glama MCP Server Directory:** https://glama.ai/mcp/servers/aunatron/8thguard-open
* **mcpservers.org Listing:** https://mcpservers.org/servers/aunatron/8thguard-open
* **Code License:** Apache License 2.0 (`LICENSE`)
* **Benchmark & Field Note Data License:** CC-BY-4.0 (`DATA_LICENSE`)

[![8thGuard MCP server](https://glama.ai/mcp/servers/aunatron/8thguard-open/badges/score.svg)](https://glama.ai/mcp/servers/aunatron/8thguard-open)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/aunatron/8thguard-open)

You can browse the `@8thguard/mcp-server` tool definitions, inspect its quality and maintenance score on [Glama](https://glama.ai/mcp/servers/aunatron/8thguard-open), or test it online before installing with [MCP Inspector](https://glama.ai/mcp/inspector).

> **Operating Boundaries:** Every published package is strictly read-only and non-custodial. The packages have no wallet connections, no private key custody, no escrow, no fund movement, and no personal data written onchain.

---

## Packages Included (`v0.2.2` source candidate)

| Path | Package / Registry | License | What It Does |
| :--- | :--- | :--- | :--- |
| `packages/receipt-verifier` | `@8thguard/receipt-verifier` (npm) | `Apache-2.0` | Zero-dependency Node 20+ / Web Crypto strict canonical JSON parser (rejecting duplicate keys and float drift) and `Ed25519` verifier for Agent and Watch Evidence Receipts, keeping content integrity, expiry, live revocation, and coverage strictly separate. |
| `packages/mcp-server` | `@8thguard/mcp-server` (npm & MCP Registry `io.github.aunatron/8thguard`) | `Apache-2.0` | Zero-dependency, read-only Model Context Protocol server exposing offline `Ed25519` receipt verification, duplicate-key JSON receipt checking, canonical envelope hashing, read-only Celo/Base `EvidenceRegistry` anchor inspection, `ERC-8021` suffix decoding, Base Mainnet USDC check pricing lookup (`0.80 USDC` Quick Agent Check), and public report ID lookup (`verify_public_report`) over stdio. |
| `packages/agentkit-action-provider` | `@8thguard/agentkit-action-provider` (standalone AgentKit plugin) | `Apache-2.0` | Read-only, non-custodial Coinbase AgentKit `ActionProvider` wrapping the same offline `Ed25519` Watch/Agent receipt verifiers, Base/Celo bytecode-pinned `EvidenceRegistry` anchor checks, `ERC-8021` decoding, Base USDC check pricing lookup, and public report ID lookup (compatible with Zod v3 and v4). |
| `packages/network-evidence` | `eighthguard-network-evidence` (PyPI) | `Apache-2.0` | Bounded, read-only Python transaction observers across 14 network configurations (Ethereum, Base, Arbitrum, Optimism, Polygon, Avalanche C-Chain, Celo, BNB Chain, XDC Mainnet/Apothem, Solana Mainnet/Devnet, Stellar Mainnet/Testnet) with explicit unknowns, exact decimal strings, a read-only `ERC-3643` RWA preflight inspector (`inspect_erc3643` + `examples/erc3643_rwa_inspect.py`), and `examples/vet402_join_verify.py` for HTTP 402 settled-4xx reconciliation. |
| `contracts/evidence-registry` | Solidity `0.8.36` | `Apache-2.0` | Opaque SHA-256 receipt commitment and expiry registry with two-step ownership transfer, Sourcify/Blockscout verification CLI, local Anvil tests, and live source-verified deployments on Celo Mainnet (`0x17ECfb9002d4C1f44FF7Ede4663b7Df10372733E`) and Base Mainnet (`0x17FdB57Bf78074753F896292f1e7f5fFAD8961b4`). |
| `benchmarks/field-notes` | `FN-001` to `FN-004` | `CC-BY-4.0` | Synthetic, privacy-safe cross-market failure fixtures (split-rail finality divergence, Solana wallet authority vs. SPL ATA mapping, OWASP ASI06 shared-origin illusion, and ERC-3643 RWA freeze/eligibility gaps). |

---

## Free Offline Tools vs. Paid Live Intelligence

| | Free tools in this repository | Paid Watch check |
| :--- | :--- | :--- |
| What it does | Verifies receipt signatures, hashes envelopes, reads onchain anchors and public transactions | Runs one automated check of a wallet address, transaction or contract and issues a signed receipt |
| Runs on | Your machine, with a public RPC for chain reads | `8thguard.com` |
| Account or key | None | None with a payer wallet signature |
| Price | Free under Apache-2.0 | 0.80 USDC for one address or transaction check by an agent on Base Mainnet |
| Result | A local verification result, with live status reported as unknown | A point-in-time report and a Watch Evidence Receipt that the free verifier can check |

`get_watch_usdc_pricing` returns the current price and terms. [Buy one Watch check from an agent wallet](docs/agent-base-usdc-flow.md) covers the paid flow, with a runnable example.

---

## Candidate installation examples (`v0.2.2`)

These examples target the source candidate. Each package has its own version. Use the pinned commands only after confirming each version is available in its registry.

The verifier accepts `--agent` and `--watch` to restrict the expected receipt type. The MCP server exposes `verify_watch_receipt` and `verify_watch_receipt_json` alongside the Agent tools and `hash_evidence_envelope`. Prefer the JSON tools for raw input so duplicate keys can be detected. Pin the public keys through an independent trusted channel before verification.

```bash
# 1. Verify an exported Ed25519 Agent Evidence Receipt offline (zero npm dependencies, Node 20+)
npx @8thguard/receipt-verifier@0.2.1 --agent --receipt ./agent.json --keys ./keys.json
npx @8thguard/receipt-verifier@0.2.1 --watch --receipt ./watch.json --keys ./keys.json

# 2. Run the read-only MCP verification server over stdio (MCP Registry: io.github.aunatron/8thguard)
npx -y @8thguard/mcp-server@0.2.2

# 3. Install 14-network read-only Python observers & ERC-3643 RWA inspector (Python 3.12+)
pip install eighthguard-network-evidence==0.2.1

# 4. Add the read-only Coinbase AgentKit action provider
npm install @8thguard/agentkit-action-provider@0.1.1
```

---

## Run Tests from Source (Runs 100% Offline in Under 2 Minutes)

No private API keys, database credentials, or live RPC tokens are required to run the full automated test suite.

### 1. Verify Ed25519 Agent Evidence Receipts (Node 24, Zero Dependencies)
```bash
cd packages/receipt-verifier
node --test verifier.test.mjs
```

### 2. Run Multi-Chain Observation Tests (Python 3.12, Mocked Offline Transport)
```bash
cd packages/network-evidence
python -m pip install -e ".[dev]"
pytest tests
```

### 3. Run the Read-Only MCP Server Tests (Node 24, Zero Dependencies)
```bash
cd packages/mcp-server
npm test
```

### 4. Compile the Opaque Commitment Registry Contract (Node 24)
```bash
cd contracts/evidence-registry
npm ci --ignore-scripts
npm run compile
```
To run the full local EVM lifecycle test suite, start `npm run chain` in one terminal and run `npm test` in a second terminal.

---

## Digital Public Good Alignment & Do-No-Harm Design

* **SDG Alignment:** Supports **UN SDG 16** (accountable financial evidence and anti-fraud transparency), **SDG 9** (safe, interoperable digital public infrastructure), and **SDG 4** (open emerging-market verification literacy via synthetic Field Notes).
* **Platform Independence & Data Portability:** Offline verifiers and fixtures run without a network connection, and chain observers use standard public JSON-RPC endpoints. Two optional live lookup tools query 8thGuard: `get_watch_usdc_pricing` reads `8thguard.com`, and `verify_public_report` reads `api.8thguard.com`. All results export as standard JSON.
* **Privacy & Community Safeguards:** Zero personal data is stored or written onchain. Aunatron Systems Limited maintains active Data Controller registration under Ghana's Data Protection Act, 2012 (Act 843), verifiable via the [DPC Ghana Privacy Seal (`DPC-PSVS-2026-00207`)](https://app.dpc.gov.gh/s/DPC-PSVS-2026-00207). Community participation follows our [Code of Conduct](CODE_OF_CONDUCT.md) and [Security Policy](SECURITY.md).

---

## Commercial vs. Open Scope

This repository contains our independently usable open verification libraries, read-only chain adapters, commitment contract, and CC-BY-4.0 synthetic benchmark fixtures. Commercial SaaS applications, multi-tenant customer workspaces, billing, and Aunatron's proprietary collaborative orchestration software remain privately maintained.

We don't trust. We check.
