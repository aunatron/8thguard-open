// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aunatron Systems Limited
import { randomBytes, randomUUID } from 'node:crypto';

export const SITE = 'https://8thguard.com';
export const BASE_USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
export const MAX_AMOUNT = 800000n; // 0.80 USDC in base units. The flow stops above this.
const BASE_CHAIN = 8453;
const MAX_BYTES = 65536;
const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const HASH = /^0x[0-9a-fA-F]{64}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export class FlowError extends Error {}

/** Build one X-Payer-Signature value. For create, checkoutId is the Idempotency-Key. */
export async function payerSignature(wallet, checkoutId, action, now = Date.now()) {
  const issued = Math.floor(now / 1000);
  const expires = issued + 600;
  const nonce = randomBytes(16).toString('hex');
  const signature = await wallet.signMessage(
    `8thGuard Checkout Auth v1\ndomain: 8thguard.com\ncheckout_id: ${checkoutId.toLowerCase()}\naction: ${action}\n` +
      `issued_at: ${issued}\nexpires_at: ${expires}\nnonce: ${nonce}`,
  );
  return `v1.${issued}.${expires}.${nonce}.${signature}`;
}

async function readText(response) {
  const reader = response.body?.getReader();
  if (!reader) return '';
  const chunks = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_BYTES) {
      await reader.cancel().catch(() => {});
      throw new FlowError('Response exceeded the 64 KiB limit');
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function call(fetchImpl, path, { body, headers = {} } = {}) {
  const response = await fetchImpl(SITE + path, {
    method: body ? 'POST' : 'GET',
    redirect: 'error',
    signal: AbortSignal.timeout(30000),
    headers: { Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}), ...headers },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  const text = await readText(response);
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    // The status code still tells the caller what happened.
  }
  return { status: response.status, ok: response.ok, data, text };
}

/** Check every payment field here. Never sign typed data straight from a server response. */
export function checkInvoice(invoice, { payer, item }) {
  const valid =
    invoice && UUID.test(invoice.id) && invoice.item === item && invoice.chain_id === BASE_CHAIN &&
    String(invoice.asset).toLowerCase() === BASE_USDC.toLowerCase() &&
    ADDRESS.test(invoice.payer) && invoice.payer.toLowerCase() === payer.toLowerCase() &&
    ADDRESS.test(invoice.receiver) && !/^0x0{40}$/.test(invoice.receiver) &&
    invoice.receiver.toLowerCase() !== payer.toLowerCase() &&
    HASH.test(invoice.nonce) && Number.isSafeInteger(invoice.valid_before) &&
    /^[1-9][0-9]*$/.test(invoice.amount) && BigInt(invoice.amount) <= MAX_AMOUNT;
  if (!valid) throw new FlowError('The invoice does not match this request. Nothing was signed.');
  return invoice;
}

export function transferTypedData(invoice) {
  return {
    domain: { name: 'USD Coin', version: '2', chainId: BASE_CHAIN, verifyingContract: BASE_USDC },
    types: {
      TransferWithAuthorization: [
        { name: 'from', type: 'address' },
        { name: 'to', type: 'address' },
        { name: 'value', type: 'uint256' },
        { name: 'validAfter', type: 'uint256' },
        { name: 'validBefore', type: 'uint256' },
        { name: 'nonce', type: 'bytes32' },
      ],
    },
    primaryType: 'TransferWithAuthorization',
    message: {
      from: invoice.payer,
      to: invoice.receiver,
      value: BigInt(invoice.amount),
      validAfter: 0n,
      validBefore: BigInt(invoice.valid_before),
      nonce: invoice.nonce,
    },
  };
}

/** transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32) */
export function transferCalldata(invoice, signature) {
  if (!/^0x[0-9a-fA-F]{130}$/.test(signature)) throw new FlowError('The wallet returned an unsupported signature');
  let v = parseInt(signature.slice(-2), 16);
  if (v < 2) v += 27;
  if (v !== 27 && v !== 28) throw new FlowError('The wallet returned an unsupported signature');
  const word = (value) => BigInt(value).toString(16).padStart(64, '0');
  return (
    '0xe3ee160e' +
    [invoice.payer, invoice.receiver, invoice.amount, 0, invoice.valid_before, invoice.nonce, v].map(word).join('') +
    signature.slice(2, 130)
  );
}

/**
 * Run one paid check. Every step saves its progress first, so calling this again with the same
 * state resumes the same invoice and never sends a second payment.
 *
 * wallet: { address, signMessage(text), signTypedData(data), sendTransaction({ to, data }) }
 * store:  { load(): Promise<object>, save(state): Promise<void> }
 */
export async function buyCheck({
  wallet, store, subject, acceptedTerms, item = 'agent_usdc_check',
  fetchImpl = fetch, sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)), log = () => {},
  pollMs = 30000, maxPolls = 120,
}) {
  const state = { ...(await store.load()) };
  const save = async (patch) => {
    Object.assign(state, patch);
    await store.save(state);
  };
  const wanted = JSON.stringify({ payer: wallet.address.toLowerCase(), item, subject });
  if (state.request && state.request !== wanted) {
    throw new FlowError('The saved state belongs to a different request. Use a new state file.');
  }
  if (!state.request) await save({ request: wanted, invoiceKey: randomUUID(), checkKey: randomUUID() });
  const signed = async (id, action) => ({ 'X-Payer-Signature': await payerSignature(wallet, id, action) });

  let invoice;
  if (state.invoiceId) {
    const read = await call(fetchImpl, `/api/payments/base-usdc/${state.invoiceId}`, {
      headers: await signed(state.invoiceId, 'read'),
    });
    if (!read.ok) throw new FlowError(`The invoice could not be read (HTTP ${read.status}). Run again with the same state.`);
    invoice = checkInvoice(read.data?.invoice, { payer: wallet.address, item });
  } else {
    const pricing = await call(fetchImpl, '/api/payments/base-usdc');
    const terms = pricing.data?.terms;
    if (!pricing.ok || pricing.data?.enabled !== true || !terms) throw new FlowError('Checkout is not available');
    if (acceptedTerms !== terms.version) {
      throw new FlowError(`Read ${terms.url} and accept terms version ${terms.version} before paying`);
    }
    const created = await call(fetchImpl, '/api/payments/base-usdc', {
      headers: { 'Idempotency-Key': state.invoiceKey, ...(await signed(state.invoiceKey, 'create')) },
      body: { item, payer: wallet.address, accepted: true, terms_version: terms.version, terms_hash: terms.text_hash },
    });
    if (!created.ok) {
      throw new FlowError(`No invoice was opened (HTTP ${created.status}): ${created.data?.message ?? 'no detail'}`);
    }
    invoice = checkInvoice(created.data?.invoice, { payer: wallet.address, item });
    await save({ invoiceId: invoice.id });
  }

  if (invoice.status === 'open' && !state.transaction) {
    if (invoice.valid_before <= Date.now() / 1000 + 300) {
      throw new FlowError('The invoice has expired. Check the wallet history, then start again with a new state file.');
    }
    if (state.broadcasting) {
      throw new FlowError('An earlier run may have sent the payment. Find its hash in the wallet history and save it as "transaction". If nothing was sent, remove "broadcasting" from the state.');
    }
    const signature = await wallet.signTypedData(transferTypedData(invoice));
    const data = transferCalldata(invoice, signature);
    await save({ broadcasting: true });
    const transaction = await wallet.sendTransaction({ to: BASE_USDC, data });
    if (!HASH.test(transaction)) throw new FlowError('The wallet did not return a transaction hash. Check its history.');
    await save({ transaction });
    log(`Payment sent: ${transaction}`);
  }

  for (let poll = 0; invoice.status === 'open'; poll += 1) {
    if (poll >= maxPolls) throw new FlowError('Payment is still unconfirmed. Run again with the same state. Do not pay again.');
    const answer = await call(fetchImpl, `/api/payments/base-usdc/${invoice.id}/confirm`, {
      headers: await signed(invoice.id, 'confirm'),
      body: { transaction: state.transaction },
    }).catch((error) => {
      if (error instanceof FlowError) throw error;
      return { status: 0, ok: false, data: null };
    });
    if (answer.ok) invoice = checkInvoice(answer.data?.invoice, { payer: wallet.address, item });
    else if (answer.status !== 0 && answer.status !== 429 && answer.status !== 503) {
      throw new FlowError(`Payment was not matched: ${answer.data?.message ?? `HTTP ${answer.status}`}`);
    }
    if (invoice.status === 'open') {
      log('Waiting for Base finality');
      await sleep(pollMs);
    }
  }

  if (invoice.status === 'paid') {
    const check = await call(fetchImpl, '/api/check', {
      headers: { 'X-Checkout-ID': invoice.id, 'Idempotency-Key': state.checkKey, ...(await signed(invoice.id, 'consume')) },
      body: { ...subject, tier: 'quick' },
    });
    if (!check.ok || check.data?.ok !== true) {
      throw new FlowError(`The check did not finish: ${check.data?.message ?? `HTTP ${check.status}`} Run again with the same state.`);
    }
  } else if (invoice.status !== 'used') {
    throw new FlowError(`The invoice status is ${invoice.status}. Contact support with invoice ${invoice.id}.`);
  }

  const receipt = await call(fetchImpl, `/api/payments/checkouts/${invoice.id}/evidence-receipt`, {
    headers: await signed(invoice.id, 'read'),
  });
  if (!receipt.ok) throw new FlowError(`The receipt could not be read (HTTP ${receipt.status}). Run again with the same state.`);
  return { invoiceId: invoice.id, transaction: state.transaction, receiptJson: receipt.text };
}
