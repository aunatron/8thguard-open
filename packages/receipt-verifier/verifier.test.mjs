// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aunatron Systems Limited
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {canonical, parseStrictJson, verifyReceipt, verifyReceiptJson} from './index.mjs';

const vectors = JSON.parse(
  readFileSync(new URL('./vectors/receipt-canonical-vectors.json', import.meta.url), 'utf8'),
);

test('offline verification separates authenticity, expiry and unknown lifecycle', () => {
  const {privateKey, publicKey} = generateKeyPairSync('ed25519');
  const trust = {test: publicKey.export({format: 'der', type: 'spki'}).subarray(-32).toString('base64url')};
  const protectedHeader = {schema: 'agent-evidence-receipt.1', algorithm: 'Ed25519', key_id: 'test'};
  const body = {issued_at: '2026-01-01T00:00:00+00:00', expires_at: '2026-01-01T01:00:00+00:00', sample: true};
  const envelope = {
    protected: protectedHeader,
    body,
    signature: sign(
      null,
      Buffer.concat([Buffer.from('8thGuard Agent Evidence Receipt v1\0'), Buffer.from(canonical({protected: protectedHeader, body}))]),
      privateKey,
    ).toString('base64url'),
  };
  const valid = verifyReceipt(envelope, trust, {now: new Date('2026-01-01T00:30:00Z')});
  assert.equal(valid.integrity, true);
  assert.equal(valid.expired, false);
  assert.equal(valid.current_status, 'unknown');
  assert.equal(valid.valid_current_receipt, false);
  assert.equal(verifyReceipt(envelope, {}).integrity, false);
  assert.equal(verifyReceipt(envelope, trust, {now: new Date('2026-01-01T02:00:00Z')}).expired, true);
  assert.equal(verifyReceipt({...envelope, body: {...body, sample: false}}, trust).integrity, false);
});

test('shared cross-language canonical vectors, duplicate-key rejection, and legacy v1 compatibility', () => {
  for (const vec of vectors.canonical_valid) {
    assert.equal(canonical(vec.input), vec.expected, vec.name);
  }
  for (const vec of vectors.canonical_reject_raw) {
    assert.throws(() => parseStrictJson(vec.raw), vec.name);
  }

  const refNow = new Date(vectors.reference_now);
  const expNow = new Date(vectors.expired_now);
  const strict = vectors.signed_strict_receipt;

  const ok = verifyReceiptJson(strict.raw_json, vectors.trusted_keys, {now: refNow});
  assert.equal(ok.integrity, true);
  assert.equal(ok.trusted_publisher, true);
  assert.equal(ok.expired, false);
  assert.equal(ok.envelope_hash, strict.expected_hash);

  const expired = verifyReceiptJson(strict.raw_json, vectors.trusted_keys, {now: expNow});
  assert.equal(expired.integrity, true);
  assert.equal(expired.expired, true);

  assert.equal(verifyReceiptJson(strict.tampered_raw_json, vectors.trusted_keys, {now: refNow}).integrity, false);
  assert.equal(verifyReceiptJson(strict.duplicate_key_raw_json, vectors.trusted_keys, {now: refNow}).integrity, false);

  // Backward compatibility for pre-fix legacy v1 receipts containing Python floats (1.0)
  const legacy = vectors.signed_legacy_v1_float_receipt;
  const legacyRes = verifyReceiptJson(legacy.raw_json, vectors.trusted_keys, {now: refNow});
  assert.equal(legacyRes.integrity, true);
  assert.equal(legacyRes.trusted_publisher, true);
  assert.equal(legacyRes.envelope_hash, legacy.expected_hash);
});
