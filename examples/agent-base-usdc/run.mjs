// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aunatron Systems Limited
// Sends a real 0.80 USDC payment on Base Mainnet. Read docs/agent-base-usdc-flow.md first.
import { readFile, rename, writeFile } from 'node:fs/promises';
import { createWalletClient, http } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { base } from 'viem/chains';
import { parseStrictJson, verifyWatchReceiptJson } from '@8thguard/receipt-verifier';
import { buyCheck } from './flow.mjs';

const { PAYER_PRIVATE_KEY, ACCEPT_TERMS_VERSION, BASE_RPC_URL, STATE_FILE = './check-state.json' } = process.env;
const [kind, value] = process.argv.slice(2);
if (!PAYER_PRIVATE_KEY || !['address', 'transaction'].includes(kind) || !value) {
  throw new Error('Set PAYER_PRIVATE_KEY and ACCEPT_TERMS_VERSION, then run: node run.mjs <address|transaction> <0x value on Base>');
}
// Read the pinned keys before paying, so a missing file cannot surface after the payment.
const trustedKeys = parseStrictJson(await readFile('./keys.json', 'utf8'));

const account = privateKeyToAccount(PAYER_PRIVATE_KEY);
const client = createWalletClient({ account, chain: base, transport: http(BASE_RPC_URL) });
const result = await buyCheck({
  wallet: {
    address: account.address,
    signMessage: (message) => account.signMessage({ message }),
    signTypedData: (data) => account.signTypedData(data),
    sendTransaction: (tx) => client.sendTransaction(tx),
  },
  store: {
    load: async () => {
      try {
        return JSON.parse(await readFile(STATE_FILE, 'utf8'));
      } catch (error) {
        if (error.code === 'ENOENT') return {};
        throw error;
      }
    },
    save: async (state) => {
      await writeFile(`${STATE_FILE}.tmp`, JSON.stringify(state, null, 2), { mode: 0o600 });
      await rename(`${STATE_FILE}.tmp`, STATE_FILE);
    },
  },
  subject: { kind, chain: 'evm:8453', value },
  acceptedTerms: ACCEPT_TERMS_VERSION,
  log: console.log,
});

await writeFile('./watch.json', result.receiptJson);
const outcome = verifyWatchReceiptJson(result.receiptJson, trustedKeys);
console.log({ invoice: result.invoiceId, transaction: result.transaction, integrity: outcome.integrity, expired: outcome.expired });
if (!outcome.integrity) process.exitCode = 1;
