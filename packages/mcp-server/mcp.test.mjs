// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aunatron Systems Limited
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createMcpServer, TOOL_DEFINITIONS, validatePublicHttpsRpc } from './server.mjs';
import {
  canonical as upstreamCanonical,
  envelopeHash as upstreamHash,
  verifyReceipt as upstreamVerify,
  verifyReceiptJson as upstreamVerifyJson,
} from '../receipt-verifier/index.mjs';
import { decodeBuilderCodeSuffix as upstreamDecodeErc8021, appendBuilderCodeSuffix } from '../../contracts/evidence-registry/scripts/erc8021.mjs';

const vectors = JSON.parse(
  readFileSync(new URL('../receipt-verifier/vectors/receipt-canonical-vectors.json', import.meta.url), 'utf8'),
);

function makeSignedReceipt() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const rawPub = spki.subarray(spki.length - 32).toString('base64url');
  const header = { schema: 'agent-evidence-receipt.1', algorithm: 'Ed25519', key_id: 'test-key-1' };
  const body = {
    receipt_id: '00000000-0000-4000-8000-000000000801',
    review_id: '00000000-0000-4000-8000-000000000101',
    issued_at: '2026-12-01T10:00:00Z',
    expires_at: '2026-12-02T10:00:00Z',
    amount_usdc: '500',
    advisory_only: true,
  };
  const payload = Buffer.concat([
    Buffer.from('8thGuard Agent Evidence Receipt v1\0'),
    Buffer.from(upstreamCanonical({ protected: header, body })),
  ]);
  const signature = sign(null, payload, privateKey).toString('base64url');
  return {
    envelope: { protected: header, body, signature },
    trustedKeys: { 'test-key-1': rawPub },
  };
}

test('initialize, ping, and tools/list return read-only MCP contract', async () => {
  const srv = createMcpServer();
  const init = await srv.handleMessage({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } });
  assert.equal(init.result.protocolVersion, '2024-11-05');
  assert.equal(init.result.serverInfo.name, '@8thguard/mcp-server');

  const notif = await srv.handleMessage({ jsonrpc: '2.0', method: 'notifications/initialized' });
  assert.equal(notif, null);

  const ping = await srv.handleMessage({ jsonrpc: '2.0', id: 2, method: 'ping' });
  assert.deepEqual(ping.result, {});

  const list = await srv.handleMessage({ jsonrpc: '2.0', id: 3, method: 'tools/list' });
  assert.equal(list.result.tools.length, TOOL_DEFINITIONS.length);
  for (const t of list.result.tools) {
    assert.equal(t.annotations.readOnlyHint, true);
    assert.equal(t.annotations.destructiveHint, false);
  }
});

test('verify_agent_receipt and verify_agent_receipt_json match upstream verifier and reject duplicate keys', async () => {
  const { envelope, trustedKeys } = makeSignedReceipt();
  const refNow = new Date('2026-12-01T12:00:00Z');
  const srv = createMcpServer({ now: () => refNow });

  const okResp = await srv.handleMessage({
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: { name: 'verify_agent_receipt', arguments: { envelope, trusted_keys: trustedKeys, now_iso: '2026-12-01T12:00:00Z' } },
  });
  const okData = okResp.result.structuredContent;
  const upstream = upstreamVerify(envelope, trustedKeys, { now: refNow });
  assert.equal(okResp.result.isError, false);
  assert.equal(okData.integrity, true);
  assert.equal(okData.trusted_publisher, true);
  assert.equal(okData.expired, false);
  assert.equal(okData.current_status, 'unknown');
  assert.equal(okData.status_checked, false);
  assert.equal(okData.valid_current_receipt, false);
  assert.equal(okData.envelope_hash, upstreamHash(envelope));
  assert.equal(okData.integrity, upstream.integrity);

  // Strict raw JSON verification against shared vectors (including duplicate-key rejection)
  const strict = vectors.signed_strict_receipt;
  const rawOk = await srv.handleMessage({
    jsonrpc: '2.0',
    id: 40,
    method: 'tools/call',
    params: { name: 'verify_agent_receipt_json', arguments: { raw_json: strict.raw_json, trusted_keys: vectors.trusted_keys, now_iso: vectors.reference_now } },
  });
  assert.equal(rawOk.result.structuredContent.integrity, true);
  assert.equal(rawOk.result.structuredContent.strict_parse_rejected, false);
  assert.equal(rawOk.result.structuredContent.envelope_hash, upstreamVerifyJson(strict.raw_json, vectors.trusted_keys, { now: new Date(vectors.reference_now) }).envelope_hash);

  const dupBad = await srv.handleMessage({
    jsonrpc: '2.0',
    id: 41,
    method: 'tools/call',
    params: { name: 'verify_agent_receipt_json', arguments: { raw_json: strict.duplicate_key_raw_json, trusted_keys: vectors.trusted_keys, now_iso: vectors.reference_now } },
  });
  assert.equal(dupBad.result.structuredContent.integrity, false);
  assert.equal(dupBad.result.structuredContent.strict_parse_rejected, true);
  assert.equal(dupBad.result.structuredContent.envelope_hash, null);
});

test('hash_evidence_envelope and decode_erc8021_suffix match upstream byte-for-byte', async () => {
  const { envelope } = makeSignedReceipt();
  const srv = createMcpServer();

  const h = await srv.handleMessage({
    jsonrpc: '2.0',
    id: 6,
    method: 'tools/call',
    params: { name: 'hash_evidence_envelope', arguments: { envelope } },
  });
  assert.equal(h.result.structuredContent.envelope_hash, upstreamHash(envelope));

  const calldata = appendBuilderCodeSuffix('0x12345678', 'bc_0em9m1ml');
  const d = await srv.handleMessage({
    jsonrpc: '2.0',
    id: 7,
    method: 'tools/call',
    params: { name: 'decode_erc8021_suffix', arguments: { calldata } },
  });
  assert.deepEqual(d.result.structuredContent, upstreamDecodeErc8021(calldata));
});

test('get_watch_usdc_pricing returns 0.80 USDC agent check pricing and fails closed on network error', async () => {
  const mockPricing = {
    enabled: true,
    chain_id: 8453,
    token: 'USDC',
    decimals: 6,
    prices: [{ item: 'quick_agent_check', name: 'Quick Agent Check', amount: '800000' }],
  };
  const srv = createMcpServer({
    fetchImpl: async () => ({ ok: true, status: 200, json: async () => mockPricing }),
  });
  const ok = await srv.handleMessage({
    jsonrpc: '2.0',
    id: 10,
    method: 'tools/call',
    params: { name: 'get_watch_usdc_pricing', arguments: {} },
  });
  assert.equal(ok.result.structuredContent.fetched, true);
  assert.equal(ok.result.structuredContent.prices[0].amount, '800000');

  const offlineSrv = createMcpServer({
    fetchImpl: async () => { throw new Error('offline'); },
  });
  const bad = await offlineSrv.handleMessage({
    jsonrpc: '2.0',
    id: 11,
    method: 'tools/call',
    params: { name: 'get_watch_usdc_pricing', arguments: {} },
  });
  assert.equal(bad.result.structuredContent.fetched, false);
  assert.equal(bad.result.structuredContent.status, 'unknown');
});

test('verify_onchain_anchor decodes Active entry, fails closed on RPC error, and blocks SSRF URLs', async () => {
  const digest = '98acf382a682a13e5215515db617ddeaf1125a8067dbd5e5bbc561f09c22a3db';
  const publisher = '000000000000000000000000dd087033a869249eac276567768977da91608d2f';
  const validUntil = (1795898730).toString(16).padStart(64, '0');
  const anchoredAt = (1795855536).toString(16).padStart(64, '0');
  const statusActive = (1).toString(16).padStart(64, '0');
  const zero = '0'.repeat(64);
  const mockResult = '0x' + digest + publisher + validUntil + anchoredAt + statusActive + zero;

  const artifact = JSON.parse(
    readFileSync(
      new URL('../../contracts/evidence-registry/artifacts/EvidenceRegistry.json', import.meta.url),
      'utf8',
    ),
  );
  const runtimeHex = artifact.deployedBytecode;

  const srv = createMcpServer({
    now: () => new Date(1795860000 * 1000),
    fetchImpl: async (_url, init) => {
      const req = JSON.parse(init.body);
      if (req.method === 'eth_chainId') {
        return { ok: true, status: 200, text: async () => JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x2105' }) };
      }
      if (req.method === 'eth_getCode') {
        return { ok: true, status: 200, text: async () => JSON.stringify({ jsonrpc: '2.0', id: 1, result: runtimeHex }) };
      }
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ jsonrpc: '2.0', id: 1, result: mockResult }),
      };
    },
  });

  const res = await srv.handleMessage({
    jsonrpc: '2.0',
    id: 8,
    method: 'tools/call',
    params: {
      name: 'verify_onchain_anchor',
      arguments: {
        network: 'base',
        receipt_ref: '0x0f8df45d046490bcc600a353b56d69435bf024910c377be3acf3628c992fb55d',
        expected_digest: '0x' + digest,
      },
    },
  });
  const data = res.result.structuredContent;
  assert.equal(data.rpc_checked, true);
  assert.equal(data.bytecode_verified, true);
  assert.equal(data.publisher_matches, true);
  assert.equal(data.status, 'Active');
  assert.equal(data.expired, false);
  assert.equal(data.digest_matches, true);
  assert.equal(data.publisher, '0xdd087033a869249eac276567768977da91608d2f');

  // Mismatched bytecode on pinned registry fails closed
  const tamperedBytecodeSrv = createMcpServer({
    fetchImpl: async (_url, init) => {
      const req = JSON.parse(init.body);
      const val = req.method === 'eth_chainId' ? '0x2105' : req.method === 'eth_getCode' ? '0x60006000' : mockResult;
      return { ok: true, status: 200, text: async () => JSON.stringify({ jsonrpc: '2.0', id: 1, result: val }) };
    },
  });
  const tamperedRes = await tamperedBytecodeSrv.handleMessage({
    jsonrpc: '2.0',
    id: 81,
    method: 'tools/call',
    params: {
      name: 'verify_onchain_anchor',
      arguments: {
        network: 'base',
        receipt_ref: '0x0f8df45d046490bcc600a353b56d69435bf024910c377be3acf3628c992fb55d',
      },
    },
  });
  assert.equal(tamperedRes.result.structuredContent.rpc_checked, false);
  assert.equal(tamperedRes.result.structuredContent.status, 'unknown');

  const failingSrv = createMcpServer({
    fetchImpl: async () => { throw new Error('network unreachable'); },
  });
  const failRes = await failingSrv.handleMessage({
    jsonrpc: '2.0',
    id: 9,
    method: 'tools/call',
    params: {
      name: 'verify_onchain_anchor',
      arguments: {
        network: 'celo',
        receipt_ref: '0x0f8df45d046490bcc600a353b56d69435bf024910c377be3acf3628c992fb55d',
      },
    },
  });
  assert.equal(failRes.result.structuredContent.rpc_checked, false);
  assert.equal(failRes.result.structuredContent.status, 'unknown');

  assert.throws(() => validatePublicHttpsRpc('http://mainnet.base.org'));
  assert.throws(() => validatePublicHttpsRpc('https://127.0.0.1:8545'));
  assert.throws(() => validatePublicHttpsRpc('https://169.254.169.254/latest'));
  assert.throws(() => validatePublicHttpsRpc('https://localhost/rpc'));
});

test('stdio subprocess bin.mjs responds cleanly to initialize and tools/list', async () => {
  const binPath = fileURLToPath(new URL('./bin.mjs', import.meta.url));
  const child = spawn(process.execPath, [binPath], { stdio: ['pipe', 'pipe', 'pipe'] });
  const lines = [];
  let buf = '';
  child.stdout.on('data', (chunk) => {
    buf += chunk.toString('utf8');
    let idx;
    while ((idx = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (line) lines.push(JSON.parse(line));
    }
  });
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } }) + '\n');
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }) + '\n');
  child.stdin.end();
  await new Promise((resolve) => child.on('close', resolve));
  assert.equal(lines.length, 2);
  assert.equal(lines[0].result.serverInfo.name, '@8thguard/mcp-server');
  assert.equal(lines[1].result.tools.length, 6);
});
