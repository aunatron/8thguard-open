// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aunatron Systems Limited
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {
  canonical,
  parseStrictJson,
  verifyAgentReceipt,
  verifyAgentReceiptJson,
  verifyReceipt,
  verifyReceiptJson,
  verifyWatchReceipt,
  verifyWatchReceiptJson,
  watchSubjectCommitment,
} from './index.mjs';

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

test('verifies watch-evidence-receipt.1 and rejects cross-schema substitution', () => {
  const {privateKey, publicKey} = generateKeyPairSync('ed25519');
  const trust = {watch1: publicKey.export({format: 'der', type: 'spki'}).subarray(-32).toString('base64url')};
  const salt = '0123456789abcdef0123456789abcdef';
  const protectedHeader = {schema: 'watch-evidence-receipt.1', algorithm: 'Ed25519', key_id: 'watch1'};
  const body = {
    advisory_only: true,
    confidence: 'available',
    contract: '1.0',
    expires_at: '2026-12-20T13:00:00Z',
    issued_at: '2026-12-20T12:00:00Z',
    network: 'evm:8453',
    report_id: '8G-W-2026-00001-A',
    response_hash: 'a'.repeat(64),
    sample: false,
    subject_commitment: watchSubjectCommitment('evm:8453', '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', salt),
    subject_kind: 'address',
    subject_salt: salt,
  };
  const envelope = {
    protected: protectedHeader,
    body,
    signature: sign(
      null,
      Buffer.concat([Buffer.from('8thGuard Watch Evidence Receipt v1\0'), Buffer.from(canonical({protected: protectedHeader, body}))]),
      privateKey,
    ).toString('base64url'),
  };
  const now = new Date('2026-12-20T12:15:00Z');
  const verified = verifyReceipt(envelope, trust, {now});
  assert.equal(verified.integrity, true);
  assert.equal(verified.schema, 'watch-evidence-receipt.1');
  assert.equal(verifyReceipt(envelope, trust, {now, allowedSchemas: ['agent-evidence-receipt.1']}).integrity, false);
  const spoofed = {...envelope, protected: {...protectedHeader, schema: 'agent-evidence-receipt.1'}};
  assert.equal(verifyReceipt(spoofed, trust, {now}).integrity, false);
});

test('REC-001 through REC-017: schema separation, tamper, negative-zero, duplicate keys, strict Watch numerics, and CLI', async () => {
  const {execFileSync} = await import('node:child_process');
  const {mkdtempSync, writeFileSync, rmSync} = await import('node:fs');
  const {tmpdir} = await import('node:os');
  const {join} = await import('node:path');
  const {fileURLToPath} = await import('node:url');

  const {privateKey, publicKey} = generateKeyPairSync('ed25519');
  const trust = {watch1: publicKey.export({format: 'der', type: 'spki'}).subarray(-32).toString('base64url')};
  const salt = '0123456789abcdef0123456789abcdef';
  const watchHeader = {schema: 'watch-evidence-receipt.1', algorithm: 'Ed25519', key_id: 'watch1'};
  const watchBody = {
    advisory_only: true,
    confidence: 'partial',
    contract: '1.0',
    coverage: [{source: 'ofac', status: 'available', reason: 'No match'}],
    expires_at: '2026-12-20T13:00:00Z',
    indicators: [],
    issued_at: '2026-12-20T12:00:00Z',
    network: 'evm:8453',
    report_id: '8G-W-2026-00007-K',
    response_hash: 'b'.repeat(64),
    rules_version: '2026.12.2',
    sample: false,
    subject_commitment: watchSubjectCommitment('evm:8453', '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', salt),
    subject_kind: 'address',
    subject_salt: salt,
    tier: 'quick',
    unavailable_sources: ['un'],
    verify_url: 'https://8thguard.com/verify/8G-W-2026-00007-K',
  };
  const signWatch = (hdr, bdy) => ({
    protected: hdr,
    body: bdy,
    signature: sign(
      null,
      Buffer.concat([Buffer.from('8thGuard Watch Evidence Receipt v1\0'), Buffer.from(canonical({protected: hdr, body: bdy}))]),
      privateKey,
    ).toString('base64url'),
  });
  const watchEnv = signWatch(watchHeader, watchBody);
  const watchRaw = JSON.stringify(watchEnv);
  const now = new Date('2026-12-20T12:15:00Z');

  assert.equal(verifyWatchReceipt(watchEnv, trust, {now}).integrity, true);
  assert.equal(verifyWatchReceiptJson(watchRaw, trust, {now}).integrity, true);
  const rejectedAsAgent = verifyAgentReceipt(watchEnv, trust, {now});
  assert.equal(rejectedAsAgent.integrity, false);
  assert.equal(rejectedAsAgent.error_code, 'wrong_artifact_schema');
  assert.equal(verifyAgentReceiptJson(watchRaw, trust, {now}).integrity, false);

  const strictAgentRaw = vectors.signed_strict_receipt.raw_json;
  assert.equal(verifyAgentReceiptJson(strictAgentRaw, vectors.trusted_keys, {now: new Date(vectors.reference_now)}).integrity, true);
  assert.equal(verifyWatchReceiptJson(strictAgentRaw, vectors.trusted_keys, {now: new Date(vectors.reference_now)}).integrity, false);

  assert.equal(verifyReceipt({...watchEnv, protected: {...watchHeader, schema: 'agent-evidence-receipt.1'}}, trust, {now}).integrity, false);
  assert.equal(verifyWatchReceipt({...watchEnv, body: {...watchBody, coverage: [{source: 'ofac', status: 'unavailable'}]}}, trust, {now}).integrity, false);
  assert.equal(verifyWatchReceipt({...watchEnv, body: {...watchBody, report_id: '8G-W-2026-00008-K'}}, trust, {now}).integrity, false);
  assert.equal(verifyWatchReceipt({...watchEnv, body: {...watchBody, response_hash: 'c'.repeat(64)}}, trust, {now}).integrity, false);
  assert.equal(verifyWatchReceipt({...watchEnv, body: {...watchBody, subject_commitment: 'd'.repeat(64)}}, trust, {now}).integrity, false);

  const unknownPub = verifyWatchReceipt(watchEnv, {other: trust.watch1}, {now});
  assert.equal(unknownPub.trusted_publisher, false);
  assert.equal(unknownPub.integrity, false);

  const expOut = verifyWatchReceipt(watchEnv, trust, {now: new Date('2026-12-20T14:00:00Z')});
  assert.equal(expOut.integrity, true);
  assert.equal(expOut.expired, true);
  assert.equal(expOut.valid_current_receipt, false);

  const futureEnv = signWatch(watchHeader, {...watchBody, issued_at: '2026-12-20T12:30:00Z'});
  assert.equal(verifyWatchReceipt(futureEnv, trust, {now}).integrity, false);

  assert.throws(() => parseStrictJson('{"n":-0}'));
  assert.throws(() => parseStrictJson('{"a":1,"a":2}'));
  assert.throws(() => parseStrictJson('{"outer":{"k":1,"k":2}}'));

  for (const badNumToken of ['1.0', '1.5', '-0.0', '1e2', '9007199254740992', '-9007199254740992']) {
    const rawWithFloat = watchRaw.replace('"tier":"quick"', `"tier":"quick","num":${badNumToken}`);
    assert.equal(verifyWatchReceiptJson(rawWithFloat, trust, {now}).integrity, false);
  }
  assert.throws(() => canonical({x: 1.5}));
  assert.throws(() => canonical({x: -0}));
  assert.throws(() => canonical({x: Number.NaN}));
  assert.throws(() => canonical({x: Number.POSITIVE_INFINITY}));
  assert.throws(() => canonical({x: Number.MAX_SAFE_INTEGER + 1}));

  let deep = {leaf: 1};
  for (let i = 0; i < 25; i += 1) deep = {nest: deep};
  assert.throws(() => canonical(deep));
  assert.throws(() => canonical({'bad\u00e9': 1}));
  assert.equal(verifyWatchReceiptJson('{"pad":"' + 'x'.repeat(61000) + '"}', trust, {now}).integrity, false);
  assert.equal(verifyWatchReceipt({...watchEnv, signature: 'not-base64url!'}, trust, {now}).integrity, false);

  const tmp = mkdtempSync(join(tmpdir(), '8g-verify-cli-'));
  try {
    const cliIssued = new Date(Date.now() - 60_000).toISOString().replace(/\.\d{3}Z$/, 'Z');
    const cliExpires = new Date(Date.now() + 3600_000).toISOString().replace(/\.\d{3}Z$/, 'Z');
    const liveCliRaw = JSON.stringify(signWatch(watchHeader, {...watchBody, issued_at: cliIssued, expires_at: cliExpires}));
    const rPath = join(tmp, 'watch.json');
    const kPath = join(tmp, 'keys.json');
    writeFileSync(rPath, liveCliRaw, 'utf8');
    writeFileSync(kPath, JSON.stringify(trust), 'utf8');
    const cliPath = fileURLToPath(new URL('./cli.mjs', import.meta.url));
    const cliOut = JSON.parse(
      execFileSync(process.execPath, [cliPath, '--receipt', rPath, '--keys', kPath, '--watch'], {
        encoding: 'utf8',
      }).trim(),
    );
    assert.equal(cliOut.schema, 'watch-evidence-receipt.1');
    assert.throws(() =>
      execFileSync(process.execPath, [cliPath, '--receipt', rPath, '--keys', kPath, '--agent'], {
        encoding: 'utf8',
      }),
    );
  } finally {
    rmSync(tmp, {recursive: true, force: true});
  }
});
