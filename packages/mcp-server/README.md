# @8thguard/mcp-server

Zero-dependency, strictly read-only Model Context Protocol (MCP) server for verifying 8thGuard Agent Evidence Receipts (`Ed25519` + strict canonical JSON `SHA-256` with duplicate-key rejection), inspecting verified onchain `EvidenceRegistry` commitments on **Celo Mainnet (`42220`)** and **Base Mainnet (`8453`)**, decoding **ERC-8021** Builder Code attribution suffixes, and looking up live Base Mainnet USDC Watch check pricing (`0.80 USDC` Quick Agent Check).

## Security Boundaries
- **Read-only and non-custodial:** Never holds wallet keys, never signs transactions, and never moves funds.
- **Strict JSON & explicit unknowns:** `verify_agent_receipt_json` rejects duplicate JSON keys and malformed float tokens at parse time. Offline receipt verification always returns `current_status: "unknown"`, `status_checked: false`, and `valid_current_receipt: false`. Failed RPC or HTTP lookups fail closed with `status: "unknown"`.
- **Public HTTPS RPC guard:** Custom `rpc_url` overrides must use `https://` and reject loopback, private IPv4/IPv6, and link-local addresses.

## Tools Exposed
1. `verify_agent_receipt`: Verify a parsed `agent-evidence-receipt.1` Ed25519 envelope locally against independently pinned publisher public keys.
2. `verify_agent_receipt_json`: Verify raw JSON text of an `agent-evidence-receipt.1` receipt offline, enforcing duplicate-key rejection before deserialization.
3. `hash_evidence_envelope`: Compute canonical JSON and SHA-256 `envelope_hash`.
4. `verify_onchain_anchor`: Run a read-only `eth_call` (`entries(bytes32)`) against source-verified `EvidenceRegistry.sol` on Celo Mainnet (`0x17ECfb9002d4C1f44FF7Ede4663b7Df10372733E`) or Base Mainnet (`0x17FdB57Bf78074753F896292f1e7f5fFAD8961b4`).
5. `decode_erc8021_suffix`: Decode ERC-8021 Schema 0 Builder Code attribution suffixes (such as `bc_0em9m1ml`) from calldata.
6. `get_watch_usdc_pricing`: Read-only lookup of live Base Mainnet USDC self-serve check pricing and current service terms hash.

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
