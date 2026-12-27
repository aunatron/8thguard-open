// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aunatron Systems Limited
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import {
  eighthguardActionProvider,
  EighthGuardActionProvider,
  PROVIDER_NAME,
  PROVIDER_VERSION,
} from './index.mjs';
import {
  canonical as upstreamCanonical,
  envelopeHash as upstreamHash,
  watchSubjectCommitment,
} from '../receipt-verifier/index.mjs';
import { appendBuilderCodeSuffix } from '../../contracts/evidence-registry/scripts/erc8021.mjs';

const vectors = JSON.parse(
  readFileSync(new URL('../receipt-verifier/vectors/receipt-canonical-vectors.json', import.meta.url), 'utf8'),
);

function makeWatchReceipt() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const rawPub = spki.subarray(spki.length - 32).toString('base64url');
  const header = { schema: 'watch-evidence-receipt.1', algorithm: 'Ed25519', key_id: 'watch-k1' };
  const salt = '0123456789abcdef0123456789abcdef';
  const body = {
    advisory_only: true,
    confidence: 'available',
    contract: '1.0',
    expires_at: '2026-12-02T10:00:00Z',
    issued_at: '2026-12-01T10:00:00Z',
    network: 'evm:8453',
    report_id: '8G-W-2026-00009-A',
    response_hash: 'b'.repeat(64),
    sample: false,
    subject_commitment: watchSubjectCommitment('evm:8453', '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', salt),
    subject_kind: 'address',
    subject_salt: salt,
  };
  const signature = sign(
    null,
    Buffer.concat([
      Buffer.from('8thGuard Watch Evidence Receipt v1\0'),
      Buffer.from(upstreamCanonical({ protected: header, body })),
    ]),
    privateKey,
  ).toString('base64url');
  return {
    rawJson: JSON.stringify({ protected: header, body, signature }),
    envelope: { protected: header, body, signature },
    trustedKeys: { 'watch-k1': rawPub },
  };
}

test('ActionProvider contract matches Coinbase AgentKit expectations without touching wallet signing', () => {
  const provider = eighthguardActionProvider();
  assert.ok(provider instanceof EighthGuardActionProvider);
  assert.equal(provider.name, PROVIDER_NAME);
  assert.deepEqual(provider.actionProviders, []);

  assert.equal(provider.supportsNetwork({ protocolFamily: 'evm', networkId: 'base-mainnet', chainId: '8453' }), true);
  assert.equal(provider.supportsNetwork({ protocolFamily: 'svm', networkId: 'solana-mainnet' }), true);
  assert.equal(provider.supportsNetwork(null), false);
  assert.equal(provider.supportsNetwork({}), false);

  // Poisoned wallet provider verifies zero signing or wallet method access during getActions()
  const poisonedWallet = new Proxy(
    {},
    {
      get() {
        throw new Error('Read-only ActionProvider must never access walletProvider methods');
      },
    },
  );
  const actions = provider.getActions(poisonedWallet);
  assert.equal(actions.length, 7);
  const names = actions.map((a) => a.name);
  assert.deepEqual(names, [
    'eighthguard_verify_agent_receipt',
    'eighthguard_verify_watch_receipt',
    'eighthguard_verify_onchain_anchor',
    'eighthguard_hash_evidence_envelope',
    'eighthguard_get_watch_usdc_pricing',
    'eighthguard_verify_public_report',
    'eighthguard_decode_erc8021_suffix',
  ]);
  for (const action of actions) {
    assert.ok(action.name.length <= 64);
    assert.match(action.name, /^[a-z0-9_]+$/);
    assert.equal(typeof action.description, 'string');
    assert.equal(typeof action.invoke, 'function');
    assert.equal(typeof action.schema.parse, 'function');
  }
});

test('verify agent and watch receipt actions enforce duplicate-key rejection and schema separation', async () => {
  const provider = eighthguardActionProvider({ now: () => new Date(vectors.reference_now) });
  const actions = Object.fromEntries(provider.getActions().map((a) => [a.name, a]));
  const strict = vectors.signed_strict_receipt;

  const okAgent = JSON.parse(
    await actions.eighthguard_verify_agent_receipt.invoke({
      raw_json: strict.raw_json,
      trusted_keys: vectors.trusted_keys,
      now_iso: vectors.reference_now,
    }),
  );
  assert.equal(okAgent.integrity, true);
  assert.equal(okAgent.current_status, 'unknown');
  assert.equal(okAgent.status_checked, false);

  const dupAgent = JSON.parse(
    await actions.eighthguard_verify_agent_receipt.invoke({
      raw_json: strict.duplicate_key_raw_json,
      trusted_keys: vectors.trusted_keys,
      now_iso: vectors.reference_now,
    }),
  );
  assert.equal(dupAgent.integrity, false);
  assert.equal(dupAgent.strict_parse_rejected, true);

  // Agent receipt rejected on watch action
  const wrongOnWatch = JSON.parse(
    await actions.eighthguard_verify_watch_receipt.invoke({
      raw_json: strict.raw_json,
      trusted_keys: vectors.trusted_keys,
      now_iso: vectors.reference_now,
    }),
  );
  assert.equal(wrongOnWatch.integrity, false);
  assert.equal(wrongOnWatch.error_code, 'wrong_artifact_schema');

  // Watch receipt verifies on watch action and is rejected on agent action
  const watch = makeWatchReceipt();
  const okWatch = JSON.parse(
    await actions.eighthguard_verify_watch_receipt.invoke({
      raw_json: watch.rawJson,
      trusted_keys: watch.trustedKeys,
      now_iso: '2026-12-01T12:00:00Z',
    }),
  );
  assert.equal(okWatch.integrity, true);
  assert.equal(okWatch.advisory_only, true);
  assert.equal(okWatch.envelope_hash, upstreamHash(watch.envelope));

  const wrongOnAgent = JSON.parse(
    await actions.eighthguard_verify_agent_receipt.invoke({
      raw_json: watch.rawJson,
      trusted_keys: watch.trustedKeys,
      now_iso: '2026-12-01T12:00:00Z',
    }),
  );
  assert.equal(wrongOnAgent.integrity, false);
  assert.equal(wrongOnAgent.error_code, 'wrong_artifact_schema');
});

test('onchain anchor, canonical hash, pricing lookup, and ERC-8021 decode return JSON strings and fail closed', async () => {
  const artifact = JSON.parse(
    readFileSync(
      new URL('../../contracts/evidence-registry/artifacts/EvidenceRegistry.json', import.meta.url),
      'utf8',
    ),
  );
  const digest = '98acf382a682a13e5215515db617ddeaf1125a8067dbd5e5bbc561f09c22a3db';
  const publisher = '000000000000000000000000dd087033a869249eac276567768977da91608d2f';
  const validUntil = (1795898730).toString(16).padStart(64, '0');
  const anchoredAt = (1795855536).toString(16).padStart(64, '0');
  const statusActive = (1).toString(16).padStart(64, '0');
  const mockEntry = '0x' + digest + publisher + validUntil + anchoredAt + statusActive + '0'.repeat(64);

  const provider = eighthguardActionProvider({
    now: () => new Date(1795860000 * 1000),
    fetchImpl: async (url, init) => {
      if (String(url).includes('/api/payments/base-usdc')) {
        return Response.json({
          enabled: true,
          chain_id: 8453,
          token: 'USDC',
          decimals: 6,
          prices: [{ item: 'agent_usdc_check', amount: '800000' }],
        });
      }
      const req = JSON.parse(init.body);
      const val = {
        eth_chainId: '0x2105',
        eth_blockNumber: '0x20',
        eth_getCode: artifact.deployedBytecode,
        eth_call: mockEntry,
      };
      return Response.json({ jsonrpc: '2.0', id: req.id, result: val[req.method] });
    },
  });
  const actions = Object.fromEntries(provider.getActions().map((a) => [a.name, a]));

  const anchor = JSON.parse(
    await actions.eighthguard_verify_onchain_anchor.invoke({
      network: 'base',
      receipt_ref: '0x0f8df45d046490bcc600a353b56d69435bf024910c377be3acf3628c992fb55d',
      expected_digest: '0x' + digest,
    }),
  );
  assert.equal(anchor.verified, true);
  assert.equal(anchor.bytecode_verified, true);
  assert.equal(anchor.execution_authority, false);

  const pricing = JSON.parse(await actions.eighthguard_get_watch_usdc_pricing.invoke({}));
  assert.equal(pricing.fetched, true);
  assert.equal(pricing.prices[0].amount, '800000');

  const hashed = JSON.parse(
    await actions.eighthguard_hash_evidence_envelope.invoke({
      envelope_json: '{"b":2,"a":1}',
    }),
  );
  assert.equal(hashed.canonical_json, '{"a":1,"b":2}');
  assert.equal(hashed.envelope_hash, upstreamHash({ b: 2, a: 1 }));

  const decoded = JSON.parse(
    await actions.eighthguard_decode_erc8021_suffix.invoke({
      calldata: appendBuilderCodeSuffix('0x12345678', 'bc_0em9m1ml'),
    }),
  );
  assert.equal(decoded.codes[0], 'bc_0em9m1ml');
});

test('custom Zod-like builder option integrates cleanly for AgentKit v3/v4 hosts', () => {
  const recorded = [];
  const makeNode = (kind) => ({
    kind,
    min() { return this; },
    optional() { return this; },
    describe() { return this; },
    strict() { return this; },
    parse(v) { return v; },
  });
  const fakeZod = {
    object(shape) {
      recorded.push(Object.keys(shape));
      return makeNode('object');
    },
    string() { return makeNode('string'); },
    enum() { return makeNode('enum'); },
    record(k, v) {
      assert.ok(k && v, 'z.record must pass both key and value schemas for Zod v3 and v4 compatibility');
      return makeNode('record');
    },
  };
  const provider = eighthguardActionProvider({ z: fakeZod });
  const actions = provider.getActions();
  assert.equal(actions.length, 7);
  assert.equal(recorded.length, 7);
  assert.equal(actions[0].schema.kind, 'object');
});

test('public report action validates the ID, returns JSON and fails closed', async () => {
  const id = '8G-W-2026-00001-K';
  const report = { id, product: 'watch', issued_at: '2026-12-01T10:00:00Z', hash: 'a'.repeat(64), status: 'issued' };
  const urls = [];
  const action = (fetchImpl) => eighthguardActionProvider({ fetchImpl }).getActions()
    .find((a) => a.name === 'eighthguard_verify_public_report');
  const ok = action(async (url) => { urls.push(url); return Response.json(report); });
  assert.equal(JSON.parse(await ok.invoke({ report_id: id })).status, 'issued');
  await assert.rejects(ok.invoke({ report_id: id + '/../x' }));
  await assert.rejects(ok.invoke({}));
  assert.deepEqual(urls, ['https://api.8thguard.com/v1/verify/' + id]);
  const offline = action(async () => { throw new Error('offline'); });
  assert.equal(JSON.parse(await offline.invoke({ report_id: id })).status, 'unknown');
});

test('provider version matches its package manifest', () => {
  const manifest = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8'));
  assert.equal(manifest.version, '0.1.1');
  assert.equal(PROVIDER_VERSION, manifest.version);
});

test('embedded verification core stays byte-for-byte identical to reviewed mcp-server and receipt-verifier', () => {
  const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.equal(read('./lib/mcp-core/server.mjs'), read('../mcp-server/server.mjs'));
  assert.equal(read('./lib/mcp-core/lib/receipt.mjs'), read('../receipt-verifier/index.mjs'));
  assert.equal(read('./lib/mcp-core/lib/erc8021.mjs'), read('../mcp-server/lib/erc8021.mjs'));
});
