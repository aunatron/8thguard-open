# @8thguard/receipt-verifier

Zero-dependency Node 20+ offline strict canonical JSON parser and `Ed25519` verifier for 8thGuard Enterprise Agent Evidence Receipts (`agent-evidence-receipt.1`) and Watch Advisory Evidence Receipts (`watch-evidence-receipt.1`).

## Install & CLI Usage

```bash
# Pin official Ed25519 issuer public keys from a trusted channel
curl -s https://8thguard.com/.well-known/8thguard-receipt-keys.json -o keys.json

# Verify an enterprise Agent receipt strictly (--agent) or an advisory Watch receipt strictly (--watch)
npx @8thguard/receipt-verifier --receipt ./receipt.json --keys ./keys.json --agent
npx @8thguard/receipt-verifier --receipt ./watch-receipt.json --keys ./keys.json --watch
```

## Programmatic Usage

```js
import {
  parseStrictJson,
  verifyAgentReceiptJson,
  verifyWatchReceiptJson,
  verifyReceiptJson,
  canonical,
  envelopeHash,
} from '@8thguard/receipt-verifier';

const rawKeys = '{"8thguard-agent-2026-11-19":"3U7amA5_es9hf-pQ-aqJfm7Tmb861758vXWQipGtY3w"}';
const trustedKeys = parseStrictJson(rawKeys);
const agentOutcome = verifyAgentReceiptJson(rawAgentReceiptJson, trustedKeys);
const watchOutcome = verifyWatchReceiptJson(rawWatchReceiptJson, trustedKeys);
// { schema, integrity, trusted_publisher, expired, current_status: 'unknown', status_checked: false, valid_current_receipt: false, envelope_hash }
```

## Strict Canonical JSON & Security Boundaries

- **Exact Ed25519 signing input (`index.mjs` lines 5 to 10 and 255 to 268):** Ed25519 verifies over `domain_prefix || utf8(canonical({protected, body}))`, where `domain_prefix` is the exact 35-byte ASCII + NUL (`0x00`) string `8thGuard Agent Evidence Receipt v1\0` for `agent-evidence-receipt.1` or `8thGuard Watch Evidence Receipt v1\0` for `watch-evidence-receipt.1`. Schema-pinned helpers (`verifyAgentReceipt`, `verifyAgentReceiptJson`, `verifyWatchReceipt`, `verifyWatchReceiptJson`) reject cross-schema substitution with `error_code: "wrong_artifact_schema"`.
- **Envelope commitment hash (`envelopeHash`, `index.mjs` lines 182 to 184):** `expected_hash` / `envelope_hash` is lowercase hex `SHA-256(utf8(canonical(envelope)))` over the full signed envelope (`body`, `protected`, and `signature` sorted canonically). That full-envelope digest is what gets committed to `EvidenceRegistry.sol` on Celo and Base after signature verification; pre-signature payload identity is bound directly inside the Ed25519 signing input above.
- **Duplicate-key & float rejection (`parseStrictJson` / `verifyWatchReceiptJson`):** Rejects duplicate JSON keys at every nesting level, rejects strict floating-point spellings (`1.0`, `1.5`, `1e2`, `-0`), and requires exact safe integers or decimal strings. Backward verification of pre-fix legacy v1 Agent receipts is restricted exclusively to `agent-evidence-receipt.1`.
- **Offline integrity != live authority:** Content integrity, pinned publisher trust, expiry, live service lifecycle, and onchain registry status are separate layers. Advisory Watch receipts never establish human approval, enterprise mandate authorization, or counterparty safety. Offline verification always returns `current_status: "unknown"` and `valid_current_receipt: false`.

Shared cross-language canonical and duplicate-key test vectors ship in `vectors/receipt-canonical-vectors.json` (`node --test verifier.test.mjs`).

Licensed under the Apache License, Version 2.0.
