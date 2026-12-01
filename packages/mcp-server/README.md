# @8thguard/mcp-server

Zero-dependency, strictly read-only Model Context Protocol (MCP) server for verifying 8thGuard Agent Evidence Receipts (`Ed25519` + canonical JSON `SHA-256`), inspecting verified onchain `EvidenceRegistry` commitments on **Celo Mainnet (`42220`)** and **Base Mainnet (`8453`)**, and decoding **ERC-8021** Builder Code attribution suffixes.

## Security Boundaries
- **Read-only and non-custodial:** Never holds wallet keys, never signs transactions, and never moves funds.
- **Explicit unknowns:** Offline receipt verification returns `current_status: "unknown"`, `status_checked: false`, and `valid_current_receipt: false`. Failed RPC lookups fail closed with `status: "unknown"`.
- **Public HTTPS RPC guard:** Custom `rpc_url` overrides must use `https://` and reject loopback, private IPv4/IPv6, and link-local addresses.

## Tools Exposed
1. `verify_agent_receipt`: Verify an `agent-evidence-receipt.1` Ed25519 envelope locally against independently pinned publisher public keys.
2. `hash_evidence_envelope`: Compute canonical JSON and SHA-256 `envelope_hash`.
3. `verify_onchain_anchor`: Run a read-only `eth_call` (`entries(bytes32)`) against our source-verified `EvidenceRegistry.sol` on Celo Mainnet (`0x17ECfb9002d4C1f44FF7Ede4663b7Df10372733E`) or Base Mainnet (`0x17FdB57Bf78074753F896292f1e7f5fFAD8961b4`).
4. `decode_erc8021_suffix`: Decode ERC-8021 Schema 0 Builder Code attribution suffixes (for example `bc_0em9m1ml`) from calldata.

## Run Locally or Wire Into an MCP Client

```bash
node packages/mcp-server/bin.mjs
```

Example MCP client configuration (`claude_desktop_config.json`, Cursor, or Antigravity):

```json
{
  "mcpServers": {
    "8thguard-verify": {
      "command": "node",
      "args": ["/absolute/path/to/8thguard-open/packages/mcp-server/bin.mjs"]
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
