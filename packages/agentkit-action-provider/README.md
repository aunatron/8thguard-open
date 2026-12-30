# @8thguard/agentkit-action-provider

Standalone, Apache-2.0, strictly read-only action provider for [Coinbase AgentKit](https://github.com/coinbase/agentkit). It gives AI agents local Ed25519 verification for 8thGuard Watch and Agent Evidence Receipts, bytecode-pinned `EvidenceRegistry` anchor inspection on Base Mainnet (`8453`) and Celo Mainnet (`42220`), `ERC-8021` suffix decoding, live Base Mainnet USDC check pricing lookup (`0.80 USDC` Quick Agent Check), and public report ID lookup.

## Operating Boundaries

* Strictly read-only and non-custodial. Never calls `WalletProvider` signing or transfer methods, never requests private keys, and never submits transactions.
* Offline verification checks cryptographic signature integrity, strict duplicate-key canonical JSON formatting, pinned publisher keys, and declared validity windows only. Live revocation status stays explicitly `unknown` offline.
* Advisory `watch-evidence-receipt.1` and `agent-evidence-receipt.1` schemas are strictly separated and never interchangeable.
* Remote JSON-RPC and pricing lookups enforce HTTPS-only public host validation (SSRF blocking) and streaming 65,536-byte maximum response limits.

## Installation

```bash
npm install @coinbase/agentkit @8thguard/agentkit-action-provider
```

Requires Node.js 20+. The provider automatically picks up the host project's installed `zod` version (compatible with both Zod v3 and Zod v4 used by `@coinbase/agentkit@0.11+`), and falls back cleanly when invoked offline without `zod`.

## Usage with Coinbase AgentKit

```ts
import { AgentKit } from "@coinbase/agentkit";
import { eighthguardActionProvider } from "@8thguard/agentkit-action-provider";

const agentKit = await AgentKit.from({
  walletProvider,
  actionProviders: [eighthguardActionProvider()],
});

const actions = agentKit.getActions();
```

## Actions Exposed

| Action Name | Network I/O | Purpose |
| :--- | :--- | :--- |
| `eighthguard_verify_agent_receipt` | None (100% offline) | Strict duplicate-key canonical JSON + Ed25519 verification of `agent-evidence-receipt.1`. |
| `eighthguard_verify_watch_receipt` | None (100% offline) | Strict integer-only duplicate-key Ed25519 verification of advisory `watch-evidence-receipt.1`. |
| `eighthguard_verify_onchain_anchor` | Public HTTPS RPC | Read-only `eth_chainId`, `eth_blockNumber`, bytecode SHA-256 check, and `entries(bytes32)` lookup on Base or Celo. |
| `eighthguard_hash_evidence_envelope` | None (100% offline) | Deterministic canonical JSON string and SHA-256 envelope hash. |
| `eighthguard_get_watch_usdc_pricing` | Public HTTPS GET | Read-only lookup of live Base Mainnet USDC check pricing and current service terms hash. |
| `eighthguard_verify_public_report` | Public HTTPS GET | Read-only lookup of one report ID's published issuance metadata and status. Unreadable answers return `unknown`. |
| `eighthguard_decode_erc8021_suffix` | None (100% offline) | Decode `ERC-8021` Schema 0 Builder Code attribution suffixes (`bc_0em9m1ml`) from calldata. |

## Tests

```bash
cd packages/agentkit-action-provider
npm test
```

## License

Apache License 2.0. Built and maintained by Aunatron Systems Limited.
