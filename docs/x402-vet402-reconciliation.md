# Reconciling HTTP 402 (`x402`) Paid Exceptions With Verifiable Evidence Receipts

Status: Public engineering note (`8thguard-open` `v0.2.1`, Apache-2.0).
Reproducible verifier: [`packages/network-evidence/examples/vet402_join_verify.py`](../packages/network-evidence/examples/vet402_join_verify.py)
Related synthetic fixtures: [`FN-001`](../benchmarks/field-notes/FN-001-split-rail-finality.json), [`FN-002`](../benchmarks/field-notes/FN-002-solana-ata-vs-owner.json)

## 1. The Operational Problem (`settled_4xx`)

In machine-to-machine `x402` commerce, an autonomous client receives an HTTP `402 Payment Required` challenge, settles a stablecoin transfer onchain, and retries the HTTP request with proof of payment. In real traffic, a recurring edge case appears: the onchain stablecoin transfer settles cleanly, yet the seller endpoint returns an HTTP `4xx` response (`settled_4xx`).

Two opposite errors break audit trails when teams handle `settled_4xx` naively:

1. **False seller accusation:** Treating any paid `4xx` response as seller fraud ignores cases where the buyer submitted a malformed payload, expired quote, or invalid parameters after settlement.
2. **Silent loss of evidence:** Discarding the paid `4xx` exchange leaves treasury, compliance, and dispute desks with an irreversible onchain debit and no bound record showing what request body was sent, which endpoint answered, or how many base units actually settled.

## 2. Buyer-Digest-to-Receipt Schema Join

To reconcile `vet402` settlement logs against independent read-only chain observations without storing raw private request payloads, 8thGuard binds three layers together by deterministic digests and exact integer base units:

| Layer | Source | Bound Fields | Verification Rule |
| :--- | :--- | :--- | :--- |
| **HTTP Exchange** | `export.csv` and `delivery.csv` | `resource_key`, `request_body` (`declared`), `request_body_sha256`, `http_status_paid`, nullable `response_body_bytes` | Match `request_body_sha256`, `resource_key`, `http_status_paid`, and exact nullable `response_body_bytes` (empty CSV cell maps to JSON `null`, never fabricated as `0`). |
| **Onchain Settlement** | Read-only RPC observation (`eighthguard-network-evidence`) | `transaction_id`, `base_units`, `source_wallet`, `caip2_network` | Compare onchain integer `base_units` strictly against `confirmed_units` (no floating-point conversion). |
| **Disposition & Receipt** | Joined JSONL + `Ed25519` receipt (`@8thguard/receipt-verifier@0.2.1`) | `disposition`, `seller_finding_issued`, canonical `envelope_hash`, `signature` | Paid `4xx` rows must keep `disposition: "inconclusive_settled_4xx"` and `seller_finding_issued: false`. Receipt JSON rejects duplicate keys and floats. |

## 3. Cross-Chain Account-Model Boundary (`FN-002`)

Reconciling the reported `payer` in HTTP delivery logs against the onchain settlement source requires network-aware rules rather than flat string equality:

- **EVM networks (`eip155:*`, such as Base Mainnet `eip155:8453`):** The HTTP delivery `payer` matches the onchain ERC-20 `Transfer` `from` address directly (case-insensitive hex equality). Any mismatch is a validation error.
- **Solana (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`):** An SPL `transferChecked` instruction debits the payer's Associated Token Account (ATA), while delivery metadata frequently records the wallet authority owner address. Comparing the two strings directly produces false payer-mismatch alerts. Reconciliation must record ATA-vs-owner resolution explicitly as an observation note rather than guessing equality (see [`FN-002`](../benchmarks/field-notes/FN-002-solana-ata-vs-owner.json)).

## 4. Reproducing the Join Check Locally

The standalone join verifier in this repository uses the Python standard library only (`Python 3.10+`, zero external dependencies):

```bash
python3 packages/network-evidence/examples/vet402_join_verify.py \
  --export ./export.csv \
  --delivery ./delivery.csv \
  --records ./vet402_8thguard_joined.jsonl
```

The script checks every `settled_4xx` row whose `request_body` is `declared` and confirms:

1. Every joined record keeps `disposition == "inconclusive_settled_4xx"` and `seller_finding_issued is False`.
2. `request_body_sha256`, `resource_key`, `http_status_paid`, `transaction_id`, and nullable `response_body_bytes` agree with the source CSVs.
3. Onchain integer `base_units` match `confirmed_units` exactly.
4. EVM payer addresses match ERC-20 senders, while Solana owner-versus-ATA differences are counted separately for explicit owner resolution.

## 5. Binding Verified Records Into Offline Receipts (`v0.2.1`)

Once a review or Watch check concludes, 8thGuard signs the evidence envelope using domain-separated `Ed25519` signatures and strict canonical JSON (duplicate-key rejection on raw parse, safe integers or decimal strings only). Downstream agents, buyers, or compliance desks verify exported receipts offline with zero network calls:

```bash
# Fetch and pin official 8thGuard issuer keys
curl -s https://8thguard.com/.well-known/8thguard-receipt-keys.json -o keys.json

# Verify an exported receipt offline (supports agent-evidence-receipt.1 and watch-evidence-receipt.1)
npx -y @8thguard/receipt-verifier@0.2.1 --receipt ./receipt.json --keys ./keys.json
```

Or expose the same read-only verification and Base/Celo `EvidenceRegistry` anchor tools to any MCP client:

```bash
npx -y @8thguard/mcp-server@0.2.1
```

## 6. Explicit Scope Limits

- Reconciling a `settled_4xx` exchange proves what settled onchain and what the HTTP logs recorded. It does not prove off-chain merchant intent, service fulfillment quality, or legal liability.
- Offline receipt verification confirms cryptographic integrity against pinned issuer keys only; live revocation or superseding status stays `unknown` offline until checked online or against a pinned `EvidenceRegistry` anchor.
- All tools in `8thguard-open` are strictly read-only and non-custodial. They never hold wallet keys, initiate refunds, or execute payments.
