// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aunatron Systems Limited
import test from 'node:test';
import assert from 'node:assert/strict';
import { BASE_USDC, buyCheck, checkInvoice, payerSignature, transferCalldata } from './flow.mjs';

const payer = '0x' + '1'.repeat(40);
const receiver = '0x' + '2'.repeat(40);
const tx = '0x' + 'a'.repeat(64);
const invoiceId = '11111111-2222-4333-8444-555555555555';
const subject = { kind: 'address', chain: 'evm:8453', value: BASE_USDC };
const TOKEN = /^v1\.\d{10,12}\.\d{10,12}\.[A-Za-z0-9_-]{16,64}\.0x[0-9a-f]{130}$/;

/** A mocked site that keeps the server rules the guide relies on. */
function world({ status = 'open', amount = '800000', confirms = [], createFails = 0, checkFails = 0 } = {}) {
  const w = { status, invoices: new Map(), sent: [], signedActions: [], saved: {}, confirmCalls: 0, checkKeys: [] };
  const invoice = () => ({
    id: invoiceId, item: 'agent_usdc_check', status: w.status, chain_id: 8453, asset: BASE_USDC, payer, receiver,
    amount, valid_before: Math.floor(Date.now() / 1000) + 86400, nonce: '0x' + 'b'.repeat(64),
  });
  w.wallet = {
    address: payer,
    signMessage: async (text) => {
      w.signedActions.push({ action: /action: (\w+)/.exec(text)[1], id: /checkout_id: (\S+)/.exec(text)[1] });
      return '0x' + 'c'.repeat(130);
    },
    signTypedData: async (data) => {
      assert.equal(data.message.value, 800000n);
      return '0x' + 'd'.repeat(128) + '1b';
    },
    sendTransaction: async (request) => {
      w.sent.push(request);
      return tx;
    },
  };
  w.store = { load: async () => structuredClone(w.saved), save: async (state) => { w.saved = structuredClone(state); } };
  w.fetchImpl = async (url, init) => {
    assert.ok(url.startsWith('https://8thguard.com/api/'));
    assert.equal(init.redirect, 'error');
    const path = url.slice('https://8thguard.com'.length);
    if (init.method === 'POST' || path !== '/api/payments/base-usdc') assert.match(init.headers['X-Payer-Signature'], TOKEN);
    if (path === '/api/payments/base-usdc' && init.method === 'GET') {
      return Response.json({ enabled: true, terms: { version: 't1', text_hash: 'e'.repeat(64), url: 'https://8thguard.com/legal/terms' } });
    }
    if (path === '/api/payments/base-usdc') {
      const key = init.headers['Idempotency-Key'];
      assert.equal(w.signedActions.at(-1).id, key);
      w.invoices.set(key, (w.invoices.get(key) ?? 0) + 1);
      if (createFails-- > 0) throw new TypeError('connection lost');
      return Response.json({ invoice: invoice() });
    }
    if (path.endsWith('/confirm')) {
      const step = confirms[w.confirmCalls++] ?? 'paid';
      if (typeof step === 'number') return Response.json({ message: 'later' }, { status: step });
      w.status = step;
      return Response.json({ invoice: invoice() });
    }
    if (path === '/api/check') {
      w.checkKeys.push(init.headers['Idempotency-Key']);
      if (checkFails-- > 0) return Response.json({ ok: false, message: 'busy' }, { status: 503 });
      w.status = 'used';
      return Response.json({ ok: true, check: {} });
    }
    if (path.endsWith('/evidence-receipt')) return new Response('{"receipt":true}');
    return Response.json({ invoice: invoice() });
  };
  w.run = (extra = {}) => buyCheck({
    wallet: w.wallet, store: w.store, subject, acceptedTerms: 't1', fetchImpl: w.fetchImpl, sleep: async () => {}, ...extra,
  });
  return w;
}

test('pays once, waits for finality, runs the check and returns the raw receipt', async () => {
  const w = world({ confirms: ['open', 429, 503, 'paid'] });
  const out = await w.run();
  assert.equal(out.receiptJson, '{"receipt":true}');
  assert.equal(w.sent.length, 1);
  assert.equal(w.sent[0].to, BASE_USDC);
  assert.deepEqual([...new Set(w.signedActions.map((s) => s.action))], ['create', 'confirm', 'consume', 'read']);
});

test('a lost create response is retried with the same Idempotency-Key', async () => {
  const w = world({ createFails: 1 });
  await assert.rejects(w.run(), /connection lost/);
  await w.run();
  assert.deepEqual([...w.invoices.values()], [2]);
  assert.equal(w.sent.length, 1);
});

test('a failed check resumes on the same invoice and key without a second payment', async () => {
  const w = world({ checkFails: 1 });
  await assert.rejects(w.run(), /did not finish/);
  await w.run();
  assert.equal(w.sent.length, 1);
  assert.equal(w.checkKeys.length, 2);
  assert.equal(new Set(w.checkKeys).size, 1);
  await w.run();
  assert.equal(w.checkKeys.length, 2);
});

test('an uncertain broadcast is never repeated automatically', async () => {
  const w = world();
  w.wallet.sendTransaction = async () => { w.sent.push(1); throw new Error('RPC timeout'); };
  await assert.rejects(w.run(), /RPC timeout/);
  await assert.rejects(w.run(), /may have sent the payment/);
  assert.equal(w.sent.length, 1);
});

test('stops before signing on a wrong price, unaccepted terms, a rejected transfer or reused state', async () => {
  const expensive = world({ amount: '800001' });
  await assert.rejects(expensive.run(), /Nothing was signed/);
  assert.equal(expensive.sent.length, 0);
  const terms = world();
  await assert.rejects(terms.run({ acceptedTerms: 't0' }), /accept terms version t1/);
  assert.equal(terms.invoices.size, 0);
  const rejected = world({ confirms: [409] });
  await assert.rejects(rejected.run(), /Payment was not matched/);
  const reused = world();
  await reused.run();
  await assert.rejects(reused.run({ subject: { ...subject, value: payer } }), /different request/);
});

test('invoice checks and calldata encoding are exact', async () => {
  const good = { id: invoiceId, item: 'agent_usdc_check', chain_id: 8453, asset: BASE_USDC, payer, receiver,
    amount: '800000', valid_before: 1900000000, nonce: '0x' + 'b'.repeat(64) };
  for (const bad of [{ chain_id: 1 }, { asset: receiver }, { payer: receiver }, { receiver: payer }, { item: 'other' }, { nonce: '0x1' }]) {
    assert.throws(() => checkInvoice({ ...good, ...bad }, { payer, item: 'agent_usdc_check' }));
  }
  const data = transferCalldata(good, '0x' + 'd'.repeat(64) + 'e'.repeat(64) + '01');
  assert.equal(data.slice(0, 10), '0xe3ee160e');
  assert.equal(data.length, 10 + 9 * 64);
  assert.equal(BigInt('0x' + data.slice(10 + 6 * 64, 10 + 7 * 64)), 28n);
  assert.ok(data.endsWith('d'.repeat(64) + 'e'.repeat(64)));
  let text;
  await payerSignature({ signMessage: async (m) => { text = m; return '0x'; } }, invoiceId, 'read', 1800000000000);
  assert.match(text, /^8thGuard Checkout Auth v1\ndomain: 8thguard\.com\ncheckout_id: [0-9a-f-]{36}\naction: read\nissued_at: 1800000000\nexpires_at: 1800000600\nnonce: [0-9a-f]{32}$/);
});
