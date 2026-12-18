# @8thguard/receipt-verifier

Zero-dependency Node 20+ offline strict canonical JSON parser and `Ed25519` verifier for 8thGuard Agent Evidence Receipts (`agent-evidence-receipt.1`).

## Install & CLI Usage

```bash
# Pin official Ed25519 issuer public keys from a trusted channel
curl -s https://8thguard.com/.well-known/8thguard-receipt-keys.json -o keys.json

# Verify offline via npx (zero runtime dependencies)
npx @8thguard/receipt-verifier --receipt ./receipt.json --keys ./keys.json
# or positional:
npx @8thguard/receipt-verifier ./receipt.json ./keys.json
```

## Programmatic Usage

```js
import { parseStrictJson, verifyReceiptJson, canonical, envelopeHash } from '@8thguard/receipt-verifier';

const rawKeys = '{"8thguard-agent-2026-11-19":"3U7amA5_es9hf-pQ-aqJfm7Tmb861758vXWQipGtY3w"}';
const trustedKeys = parseStrictJson(rawKeys);
const outcome = verifyReceiptJson(rawReceiptJsonString, trustedKeys);
// { integrity, trusted_publisher, expired, current_status: 'unknown', status_checked: false, valid_current_receipt: false, envelope_hash }
```

## Strict Canonical JSON & Security Boundaries

- **Domain separation:** `8thGuard Agent Evidence Receipt v1\0` prepended to UTF-8 canonical JSON of `{protected, body}`.
- **Duplicate-key & float rejection (`parseStrictJson` / `verifyReceiptJson`):** Rejects duplicate JSON keys at every nesting level (preventing parser-shadowing attacks where `JSON.parse` silently collapses `{"amount":"500","amount":"5000"}`), rejects strict floating-point spellings (`1.0`, `1.5`, `1e2`, `-0`), and requires exact safe integers or decimal strings. Backward verification of pre-fix legacy v1 receipts is preserved via path-scoped token tracking.
- **Offline integrity != live authority:** Content integrity, pinned publisher trust, expiry, live service lifecycle, and onchain registry status are separate layers. Offline verification always returns `current_status: "unknown"` and `valid_current_receipt: false`.

Shared cross-language canonical and duplicate-key test vectors ship in `vectors/receipt-canonical-vectors.json` (`node --test verifier.test.mjs`).

Licensed under the Apache License, Version 2.0.
