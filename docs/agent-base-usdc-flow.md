# Buy one Watch check from an agent wallet

An agent can pay 0.80 USDC on Base Mainnet for one check of a wallet address or a transaction. It needs no account, API key or cookie. The payer wallet signs each request instead. The result is a signed Watch Evidence Receipt that anyone can verify offline.

The runnable example is in [`examples/agent-base-usdc`](../examples/agent-base-usdc). `flow.mjs` holds the whole flow and has offline tests. `run.mjs` connects it to a real wallet.

## Before you start

* Use a separate wallet with a small balance. It needs 0.80 USDC and a little ETH on Base, because the payer sends the transaction and pays the network fee.
* The wallet must be a plain key account. Smart contract wallets cannot sign this flow yet.
* Read the [service terms](https://8thguard.com/legal/terms). A person or company must accept them before the agent pays.
* Allow about 20 minutes. The payment counts only after Base marks its block as final.
* 8thGuard never holds your key and never moves your funds. There is no balance to top up and no automatic refund.

## Run it

This sends a real payment.

```bash
cd examples/agent-base-usdc
npm install

# Save the publisher keys and compare them with a copy you trust before relying on them.
curl -s https://8thguard.com/.well-known/8thguard-receipt-keys.json -o keys.json

# The current terms version is in the terms.version field.
curl -s https://8thguard.com/api/payments/base-usdc

# Load PAYER_PRIVATE_KEY from your secret manager, not from shell history.
export ACCEPT_TERMS_VERSION="the version you read"
node run.mjs address 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913
```

If the run stops for any reason, run the same command again. Progress is kept in `check-state.json`, so the script returns to the same invoice. Delete that file only when you want to buy another check.

`BASE_RPC_URL` is optional and sets your own Base RPC endpoint. `STATE_FILE` is optional and sets another progress file.

## The signature

Each request carries `X-Payer-Signature: v1.<issued_at>.<expires_at>.<nonce>.<signature>`. The signature is an EIP-191 personal signature by the payer wallet over this exact text, with single line feeds and no trailing newline:

```text
8thGuard Checkout Auth v1
domain: 8thguard.com
checkout_id: <uuid in lower case>
action: <create, read, confirm or consume>
issued_at: <unix seconds>
expires_at: <unix seconds>
nonce: <16 to 64 characters from A-Z a-z 0-9 _ ->
```

A signature lasts at most 15 minutes and works for one action on one checkout. Sign a new one for each request.

## The requests

| Step | Request | Action | `checkout_id` |
| :--- | :--- | :--- | :--- |
| 1. Read price and terms | `GET /api/payments/base-usdc` | none | none |
| 2. Open an invoice | `POST /api/payments/base-usdc` with `Idempotency-Key` | `create` | the `Idempotency-Key` UUID |
| 3. Pay | `transferWithAuthorization` on Base USDC | none | none |
| 4. Confirm | `POST /api/payments/base-usdc/{id}/confirm` | `confirm` | the invoice ID |
| 5. Run the check | `POST /api/check` with `X-Checkout-ID` and `Idempotency-Key` | `consume` | the invoice ID |
| 6. Fetch the receipt | `GET /api/payments/checkouts/{id}/evidence-receipt` | `read` | the invoice ID |

All paths are on `https://8thguard.com`. An invoice can be read again at any time with `GET /api/payments/base-usdc/{id}` and the `read` action.

Before signing the payment, compare the invoice with what you asked for: chain `8453`, the native USDC contract `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`, your own payer address, and an amount no higher than `800000` base units. `flow.mjs` builds the payment data itself and does not sign data supplied by the server.

## Retries

* **Opening an invoice.** Save the `Idempotency-Key` before the first request. The same wallet, key and request return the same invoice while it is open, and also after it is paid or used.
* **Expired invoice.** An unpaid invoice expires after 24 hours and answers `409`. Use a new key. If a payment was already sent, do not pay again. Contact support with the invoice ID and transaction hash.
* **Paying.** The transfer carries a nonce that is fixed for the invoice, so the USDC contract accepts it once.
* **Confirming.** Status `open` means the block is not final yet. Send the same transaction hash again, about every 30 seconds. Do the same after `429` or `503`.
* **Running the check.** Reuse one `Idempotency-Key` for the check. A repeat returns the stored result and does not use a second payment.

| Answer | Meaning |
| :--- | :--- |
| `401 payer_signature_invalid` | The signature is expired, covers different text or comes from another wallet. |
| `409 invoice_exists` | This wallet and key already have an invoice. Repeat the request with a `create` signature to read it. |
| `409` on confirm | The transaction does not match the invoice. Do not pay again. |
| `429` | Wait for the time in `Retry-After`, or one minute. |

## Verify the receipt offline

`run.mjs` saves the receipt as `watch.json` and verifies it. To verify it again on any machine:

```bash
npx @8thguard/receipt-verifier@0.2.1 --watch --receipt ./watch.json --keys ./keys.json
```

`integrity: true` means the receipt was signed by the pinned key and has not changed. It records what 8thGuard observed at one time. It does not say that an address is safe, and it does not approve a transaction. After its validity window the receipt reports `expired: true`, and the command exits with code 1.
