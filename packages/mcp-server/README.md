# @8thguard/mcp-server

Zero-dependency, strictly read-only Model Context Protocol (MCP) server for verifying 8thGuard Enterprise Agent Evidence Receipts (`agent-evidence-receipt.1`) and Watch Advisory Evidence Receipts (`watch-evidence-receipt.1`) with strict schema separation (`Ed25519` + canonical JSON `SHA-256` with duplicate-key rejection), inspecting verified onchain `EvidenceRegistry` commitments on **Celo Mainnet (`42220`)** and **Base Mainnet (`8453`)**, decoding **ERC-8021** Builder Code attribution suffixes, looking up live Base Mainnet USDC Watch check pricing (`0.80 USDC` `agent_usdc_check` for wallet address and transaction checks), and reading the published status of an 8thGuard report ID.

## Security Boundaries
- **Read-only and non-custodial:** Never holds wallet keys, never signs transactions, and never moves funds.
- **Strict schema separation & explicit unknowns:** `verify_agent_receipt` and `verify_agent_receipt_json` accept `agent-evidence-receipt.1` only (rejecting `watch-evidence-receipt.1` with `error_code: "wrong_artifact_schema"`), while `verify_watch_receipt` and `verify_watch_receipt_json` accept `watch-evidence-receipt.1` only with strict integer-only JSON parsing (zero float fallback). Offline receipt verification always returns `current_status: "unknown"`, `status_checked: false`, and `valid_current_receipt: false`.
- **Streaming 64 KiB response bound & public HTTPS RPC guard:** All HTTP and JSON-RPC responses stream through a chunked 65,536-byte reader that cancels oversized responses immediately without trusting `Content-Length`. Custom `rpc_url` overrides must use `https://` and reject loopback, private IPv4/IPv6, and link-local addresses. Bodies without a bounded streaming reader are rejected without buffering. The provider can see the opaque lookup reference. A caller-provided RPC endpoint or registry yields an observation only.

### Anchor interpretation

Both Base and Celo lookups read runtime code and the six-word entry at one block height. Each RPC reply must match the request ID and JSON-RPC protocol. The verifier rejects invalid ABI padding, inconsistent replacements, future anchoring times and durations outside the contract's positive one-day limit. Expiry is inclusive at the observation time.

A current or historical match requires a default provider, the pinned registry, runtime and publisher, an active entry and a supplied matching digest. An expired active match is historical only. Missing, withdrawn, superseded and unavailable observations remain distinct. The provider can be wrong or the chain can reorganize. No result establishes human approval, transaction authority or current off-chain revocation status.

## Tools Exposed
1. `verify_agent_receipt`: Verify a parsed `agent-evidence-receipt.1` Ed25519 envelope locally against independently pinned publisher public keys.
2. `verify_agent_receipt_json`: Verify raw JSON text of an `agent-evidence-receipt.1` receipt offline, enforcing duplicate-key rejection before deserialization.
3. `verify_watch_receipt`: Verify a parsed advisory `watch-evidence-receipt.1` Ed25519 envelope locally (never implies human approval, mandate authority, or counterparty safety).
4. `verify_watch_receipt_json`: Verify raw JSON text of an advisory `watch-evidence-receipt.1` receipt offline with duplicate-key and strict integer-only JSON enforcement.
5. `hash_evidence_envelope`: Compute canonical JSON and SHA-256 `envelope_hash`.
6. `verify_onchain_anchor`: Run a read-only `eth_call` (`entries(bytes32)`) against source-verified `EvidenceRegistry.sol` on Celo Mainnet (`0x17ECfb9002d4C1f44FF7Ede4663b7Df10372733E`) or Base Mainnet (`0x17FdB57Bf78074753F896292f1e7f5fFAD8961b4`) with chain ID, runtime bytecode SHA-256, publisher match, digest match, and validity-window classification.
7. `decode_erc8021_suffix`: Decode ERC-8021 Schema 0 Builder Code attribution suffixes (such as `bc_0em9m1ml`) from calldata.
8. `get_watch_usdc_pricing`: Read-only lookup of live Base Mainnet USDC self-serve check pricing and current service terms hash.
9. `verify_public_report`: Read-only lookup of one report ID at `api.8thguard.com`. Returns the published product, issue time, hash and status, or `not_found`. The ID format and check character are validated first. A timeout, rate limit or unexpected response returns `unknown`. The result covers issuance metadata only, not report contents or subject safety.

Tools 1 to 5 and 7 make no network request. Tool 6 uses a public RPC endpoint. Tools 8 and 9 query 8thGuard.

## Wire Into Any MCP Client (Claude Desktop, Cursor, Antigravity)

```json
{
  "mcpServers": {
    "8thguard-verify": {
      "command": "npx",
      "args": ["-y", "@8thguard/mcp-server"]
    }
  }
}
```

## Test

```bash
cd packages/mcp-server
npm test
```

Licensed under the Apache License, Version 2.0.
