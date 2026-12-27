// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aunatron Systems Limited
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createMcpServer, readBoundedJson, SERVER_INFO, TOOL_DEFINITIONS, validatePublicHttpsRpc } from './server.mjs';
import {
  canonical as upstreamCanonical,
  envelopeHash as upstreamHash,
  verifyReceipt as upstreamVerify,
  verifyReceiptJson as upstreamVerifyJson,
  watchSubjectCommitment,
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
    prices: [{ item: 'agent_usdc_check', name: 'AI Agent Quick Check (Base USDC)', subject_kinds: ['address', 'transaction'], amount: '800000' }],
  };
  const srv = createMcpServer({
    fetchImpl: async () => Response.json(mockPricing),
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
      const val = { eth_chainId: '0x2105', eth_blockNumber: '0x20', eth_getCode: runtimeHex, eth_call: mockResult };
      return Response.json({ jsonrpc: '2.0', id: req.id, result: val[req.method] });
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
      const val = req.method === 'eth_chainId' ? '0x2105' : req.method === 'eth_blockNumber' ? '0x20' : req.method === 'eth_getCode' ? '0x60006000' : mockResult;
      return Response.json({ jsonrpc: '2.0', id: req.id, result: val });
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
  assert.equal(lines[1].result.tools.length, TOOL_DEFINITIONS.length);
  assert.equal(TOOL_DEFINITIONS.length, 9);
});

test('REC-001..005 & REC-012: MCP tools strictly separate Watch and Agent receipts and reject {"n":-0}', async () => {
  const { envelope: agentEnv, trustedKeys: agentKeys } = makeSignedReceipt();
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const rawPub = spki.subarray(spki.length - 32).toString('base64url');
  const watchHeader = { schema: 'watch-evidence-receipt.1', algorithm: 'Ed25519', key_id: 'watch-key-1' };
  const salt = '0123456789abcdef0123456789abcdef';
  const watchBody = {
    advisory_only: true,
    confidence: 'available',
    contract: '1.0',
    expires_at: '2026-12-02T10:00:00Z',
    issued_at: '2026-12-01T10:00:00Z',
    network: 'evm:8453',
    report_id: '8G-W-2026-00001-A',
    response_hash: 'a'.repeat(64),
    sample: false,
    subject_commitment: watchSubjectCommitment('evm:8453', '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', salt),
    subject_kind: 'address',
    subject_salt: salt,
  };
  const watchEnv = {
    protected: watchHeader,
    body: watchBody,
    signature: sign(
      null,
      Buffer.concat([
        Buffer.from('8thGuard Watch Evidence Receipt v1\0'),
        Buffer.from(upstreamCanonical({ protected: watchHeader, body: watchBody })),
      ]),
      privateKey,
    ).toString('base64url'),
  };
  const watchKeys = { 'watch-key-1': rawPub };
  const srv = createMcpServer({ now: () => new Date('2026-12-01T12:00:00Z') });

  // REC-001: Watch receipt succeeds on verify_watch_receipt & verify_watch_receipt_json
  const wOk = await srv.runTool('verify_watch_receipt', { envelope: watchEnv, trusted_keys: watchKeys });
  assert.equal(wOk.integrity, true);
  assert.equal(wOk.advisory_only, true);
  assert.equal(wOk.envelope_hash, upstreamHash(watchEnv));

  const wJsonOk = await srv.runTool('verify_watch_receipt_json', { raw_json: JSON.stringify(watchEnv), trusted_keys: watchKeys });
  assert.equal(wJsonOk.integrity, true);
  assert.equal(wJsonOk.envelope_hash, upstreamHash(watchEnv));

  // REC-003 & REC-004: Watch receipt supplied to verify_agent_receipt / verify_agent_receipt_json is REJECTED
  const wOnAgent = await srv.runTool('verify_agent_receipt', { envelope: watchEnv, trusted_keys: watchKeys });
  assert.equal(wOnAgent.integrity, false);
  assert.equal(wOnAgent.error_code, 'wrong_artifact_schema');

  const wOnAgentJson = await srv.runTool('verify_agent_receipt_json', { raw_json: JSON.stringify(watchEnv), trusted_keys: watchKeys });
  assert.equal(wOnAgentJson.integrity, false);
  assert.equal(wOnAgentJson.error_code, 'wrong_artifact_schema');

  // REC-005: Agent receipt supplied to verify_watch_receipt / verify_watch_receipt_json is REJECTED
  const aOnWatch = await srv.runTool('verify_watch_receipt', { envelope: agentEnv, trusted_keys: agentKeys });
  assert.equal(aOnWatch.integrity, false);
  assert.equal(aOnWatch.error_code, 'wrong_artifact_schema');

  const aOnWatchJson = await srv.runTool('verify_watch_receipt_json', { raw_json: JSON.stringify(agentEnv), trusted_keys: agentKeys });
  assert.equal(aOnWatchJson.integrity, false);
  assert.equal(aOnWatchJson.error_code, 'wrong_artifact_schema');

  // REC-012: {"n":-0} rejected on MCP raw JSON paths
  const negZero = await srv.runTool('verify_watch_receipt_json', { raw_json: '{"n":-0}', trusted_keys: watchKeys });
  assert.equal(negZero.integrity, false);
  assert.equal(negZero.strict_parse_rejected, true);
});

test('OSS-001..012: manifest parity, streaming 65536-byte limit with reader cancellation, and unexpected publisher protection', async () => {
  const rootManifest = JSON.parse(readFileSync(new URL('../../server.json', import.meta.url), 'utf8'));
  const pkgManifest = JSON.parse(readFileSync(new URL('./server.json', import.meta.url), 'utf8'));
  const mcpPkg = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8'));
  const verifierPkg = JSON.parse(readFileSync(new URL('../receipt-verifier/package.json', import.meta.url), 'utf8'));
  const workflowYml = readFileSync(new URL('../../.github/workflows/release.yml', import.meta.url), 'utf8');

  // OSS-001 & OSS-002: Metadata parity across root server.json, package server.json, package.json, SERVER_INFO, and release.yml
  assert.equal(rootManifest.version, '0.2.2');
  assert.equal(rootManifest.packages[0].version, '0.2.2');
  assert.equal(pkgManifest.version, '0.2.2');
  assert.equal(pkgManifest.packages[0].version, '0.2.2');
  assert.equal(mcpPkg.version, '0.2.2');
  assert.equal(SERVER_INFO.version, '0.2.2');
  assert.equal(rootManifest.icons.length, 2);
  // Each package is released on its own schedule.
  assert.equal(verifierPkg.version, '0.2.1');
  assert.ok(workflowYml.includes('./mcp-publisher publish'));

  // OSS-004: Exact 65,536-byte response succeeds
  const prefix = '{"d":"';
  const suffix = '"}';
  const exactPayload = prefix + 'a'.repeat(65536 - prefix.length - suffix.length) + suffix;
  assert.equal(Buffer.byteLength(exactPayload, 'utf8'), 65536);
  const exactStream = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode(exactPayload.slice(0, 32000)));
      controller.enqueue(new TextEncoder().encode(exactPayload.slice(32000)));
      controller.close();
    },
  });
  const parsedExact = await readBoundedJson(new Response(exactStream));
  assert.equal(parsedExact.d.length, 65536 - prefix.length - suffix.length);

  // OSS-005 & OSS-006: 65,537-byte response and missing Content-Length oversized stream cancel immediately
  const overPayload = prefix + 'a'.repeat(65537 - prefix.length - suffix.length) + suffix;
  assert.equal(Buffer.byteLength(overPayload, 'utf8'), 65537);
  await assert.rejects(() => readBoundedJson(new Response(overPayload)), /65536-byte limit/);

  let cancelled = false;
  let extraChunksPulled = 0;
  const giantStream = new ReadableStream({
    pull(controller) {
      extraChunksPulled += 1;
      controller.enqueue(new Uint8Array(40000).fill(0x61));
    },
    cancel() {
      cancelled = true;
    },
  });
  await assert.rejects(() => readBoundedJson({ body: giantStream, headers: new Headers() }), /65536-byte limit/);
  assert.equal(cancelled, true);
  assert.equal(extraChunksPulled, 2); // Stopped immediately on 2nd 40KB chunk (80KB > 64KB) without pulling endless stream!

  // OSS-007: Incorrect Content-Length header is ignored in favor of actual consumed bytes
  const lyingSmall = new Response('{"ok":true}', { headers: { 'Content-Length': '9999999' } });
  assert.deepEqual(await readBoundedJson(lyingSmall), { ok: true });

  const lyingLarge = new Response(overPayload, { headers: { 'Content-Length': '10' } });
  await assert.rejects(() => readBoundedJson(lyingLarge), /65536-byte limit/);

  // OSS-008, OSS-009, OSS-011: Malformed RPC, wrong chain ID, and unexpected publisher never verify
  const artifact = JSON.parse(
    readFileSync(new URL('../../contracts/evidence-registry/artifacts/EvidenceRegistry.json', import.meta.url), 'utf8'),
  );
  const runtimeHex = artifact.deployedBytecode;
  const digest = '98acf382a682a13e5215515db617ddeaf1125a8067dbd5e5bbc561f09c22a3db';
  const wrongPublisher = '0000000000000000000000001111111111111111111111111111111111111111';
  const validUntil = (1795898730).toString(16).padStart(64, '0');
  const anchoredAt = (1795855536).toString(16).padStart(64, '0');
  const statusActive = (1).toString(16).padStart(64, '0');
  const wrongPubEntry = '0x' + digest + wrongPublisher + validUntil + anchoredAt + statusActive + '0'.repeat(64);

  const wrongPubSrv = createMcpServer({
    now: () => new Date(1795860000 * 1000),
    fetchImpl: async (_url, init) => {
      const req = JSON.parse(init.body);
      const val = req.method === 'eth_chainId' ? '0x2105' : req.method === 'eth_blockNumber' ? '0x20' : req.method === 'eth_getCode' ? runtimeHex : wrongPubEntry;
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: req.id, result: val }));
    },
  });
  const wrongPubOut = await wrongPubSrv.runTool('verify_onchain_anchor', {
    network: 'base',
    receipt_ref: '0x0f8df45d046490bcc600a353b56d69435bf024910c377be3acf3628c992fb55d',
    expected_digest: '0x' + digest,
  });
  assert.equal(wrongPubOut.publisher_matches, false);
  assert.equal(wrongPubOut.verified, false);
  assert.equal(wrongPubOut.historically_verified, false);
  assert.equal(wrongPubOut.verification_state, 'publisher_mismatch');

  const wrongChainSrv = createMcpServer({
    fetchImpl: async (_url, init) => {
      const req = JSON.parse(init.body);
      const val = req.method === 'eth_chainId' ? '0x1' : req.method === 'eth_blockNumber' ? '0x20' : req.method === 'eth_getCode' ? runtimeHex : wrongPubEntry;
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: req.id, result: val }));
    },
  });
  const wrongChainOut = await wrongChainSrv.runTool('verify_onchain_anchor', {
    network: 'base',
    receipt_ref: '0x0f8df45d046490bcc600a353b56d69435bf024910c377be3acf3628c992fb55d',
  });
  assert.equal(wrongChainOut.rpc_checked, false);
  assert.equal(wrongChainOut.verified, false);
  assert.equal(wrongChainOut.verification_state, 'unavailable');

  const malformedRpcSrv = createMcpServer({
    fetchImpl: async () => new Response('not-json-at-all'),
  });
  const malformedRpcOut = await malformedRpcSrv.runTool('verify_onchain_anchor', {
    network: 'base',
    receipt_ref: '0x0f8df45d046490bcc600a353b56d69435bf024910c377be3acf3628c992fb55d',
  });
  assert.equal(malformedRpcOut.rpc_checked, false);
  assert.equal(malformedRpcOut.verified, false);
  assert.equal(malformedRpcOut.status, 'unknown');
});

const anchorCases = JSON.parse(readFileSync(new URL('../receipt-verifier/tests/anchor-cases.json', import.meta.url)));
const runtime = JSON.parse(readFileSync(new URL('../../contracts/evidence-registry/artifacts/EvidenceRegistry.json', import.meta.url))).deployedBytecode;
const word = value => BigInt(value).toString(16).padStart(64, '0');

for (const c of anchorCases.cases) {
  test(c.id + ' anchor classification, pinned block and scope', async () => {
    const { now } = anchorCases;
    const { network = 'base', status = 1, fault } = c;
    const fields = status === 0 ? Array(6).fill(0) : [
      2, '0xdd087033a869249eac276567768977da91608d2f', now + (c.end ?? 60), now + (c.start ?? -60), status, c.next ?? 0,
    ];
    if (fault === 'publisher') fields[1] = 3;
    if (fault === 'zero_publisher') fields[1] = 0;
    if (fault === 'padding') fields[1] = BigInt(fields[1]) + (1n << 160n);
    if (fault === 'timestamp') fields[2] = 1n << 64n;
    if (fault === 'zero_digest') fields[0] = 0;
    if (fault === 'missing_nonempty') fields[0] = 1;
    const calls = {};
    const server = createMcpServer({
      now: () => new Date(now * 1000),
      fetchImpl: async (_url, init) => {
        const req = JSON.parse(init.body);
        calls[req.method] = req.params;
        const results = {
          eth_chainId: fault === 'chain' ? '0x2105junk' : network === 'base' ? '0x2105' : '0xa4ec',
          eth_blockNumber: fault === 'block' ? '0x01' : '0x20',
          eth_getCode: fault === 'code' ? '0x6001' : runtime + (fault === 'code_suffix' ? 'f' : ''),
          eth_call: '0x' + fields.map(word).join('') + (fault === 'length' ? '00' : ''),
        };
        return Response.json({
          jsonrpc: fault === 'protocol' ? '1.0' : '2.0',
          id: fault === 'id' ? 99 : fault === 'boolean_id' ? true : req.id,
          result: results[req.method],
          ...(fault === 'conflict' ? { error: null } : {}),
        });
      },
    });
    const out = await server.runTool('verify_onchain_anchor', {
      network, receipt_ref: word(1), expected_digest: c.noDigest ? undefined : word(fault === 'digest' ? 4 : 2),
      ...(c.customRpc ? { rpc_url: 'https://rpc.example.org' } : {}),
      ...(c.customRegistry ? { registry_address: '0x' + 'a'.repeat(40) } : {}),
    });
    assert.equal(out.verification_state, c.state);
    assert.equal(out.verified, c.state === 'verified_current');
    assert.equal(out.historically_verified, c.state === 'verified_historical');
    assert.equal(out.rpc_provenance, c.customRpc ? 'caller_supplied' : 'default');
    assert.equal(out.execution_authority, false);
    assert.equal(out.human_approval, false);
    assert.equal(out.live_revocation_checked, false);
    if (calls.eth_getCode) assert.equal(calls.eth_getCode[1], '0x20');
    if (calls.eth_call) assert.equal(calls.eth_call[1], '0x20');
  });
}

test('OSS2-002..006 strict streaming, cancellation, decoding, no fallback buffering', async () => {
  let consumed = 0;
  for (const field of ['text', 'json']) {
    await assert.rejects(readBoundedJson({ [field]: async () => { consumed++; return '{}'; } }), /Unsupported/);
  }
  assert.equal(consumed, 0);
  let cancelled = false;
  const oneOver = new ReadableStream({
    start(c) { c.enqueue(new Uint8Array(65536)); c.enqueue(new Uint8Array(1)); },
    cancel() { cancelled = true; },
  });
  await assert.rejects(readBoundedJson(new Response(oneOver)), /65536-byte/);
  assert.equal(cancelled, true);
  await assert.rejects(readBoundedJson(new Response(Uint8Array.of(34, 255, 34))));
  await assert.rejects(readBoundedJson(new Response('{bad')));
});

test('OSS2-007 abort applies to pricing and RPC', async () => {
  let aborts = 0;
  const server = createMcpServer({ timeoutMs: 10, fetchImpl: (_url, { signal }) => new Promise((_, reject) => {
    signal.addEventListener('abort', () => { aborts++; reject(signal.reason); }, { once: true });
  }) });
  const out = await server.runTool('verify_onchain_anchor', { network: 'base', receipt_ref: word(1) });
  assert.equal(out.verified, false);
  assert.equal(out.verification_state, 'unavailable');
  assert.equal((await server.runTool('get_watch_usdc_pricing', {})).fetched, false);
  assert.equal(aborts, 2);
});

test('OSS2-008/009/012 manifests and embedded verifier match the reviewed package', () => {
  const file = path => readFileSync(new URL(path, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const registry = JSON.parse(file('./server.json'));
  assert.deepEqual(registry, JSON.parse(file('../../server.json')));
  for (const v of [registry.version, registry.packages[0].version, SERVER_INFO.version,
    JSON.parse(file('./package.json')).version]) {
    assert.equal(v, '0.2.2');
  }
  assert.equal(file('./lib/receipt.mjs'), file('../receipt-verifier/index.mjs'));
});

test('DOC5-001 root instructions identify the candidate and supported CLI and MCP names', () => {
  const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
  const docs = read('../../README.md');
  const npmVersion = name => JSON.parse(read('../' + name + '/package.json')).version;
  assert.ok(docs.includes('v' + JSON.parse(read('../../server.json')).version + '` source candidate'));
  for (const name of ['receipt-verifier', 'mcp-server', 'agentkit-action-provider']) {
    const pins = [...docs.matchAll(new RegExp('@8thguard/' + name + '@(\\d+\\.\\d+\\.\\d+)', 'g'))].map(m => m[1]);
    assert.ok(pins.length > 0, name + ' is pinned in the README');
    assert.deepEqual([...new Set(pins)], [npmVersion(name)]);
  }
  const python = /^version = "([^"]+)"/m.exec(read('../network-evidence/pyproject.toml'))[1];
  assert.ok(docs.includes('eighthguard-network-evidence==' + python));
  for (const name of ['verify_watch_receipt', 'verify_watch_receipt_json', 'hash_evidence_envelope', 'verify_public_report']) {
    assert.ok(TOOL_DEFINITIONS.some(t => t.name === name) && docs.includes(name));
  }
  for (const flag of ['--watch', '--agent']) {
    assert.ok(docs.includes(flag) && read('../receipt-verifier/cli.mjs').includes(flag));
  }
});

const REPORT_ID = '8G-W-2026-00001-K';
const REPORT = { id: REPORT_ID, product: 'watch', issued_at: '2026-12-01T10:00:00Z', hash: 'a'.repeat(64), status: 'issued', pdf_sha256: 'b'.repeat(64) };
const lookup = (fetchImpl, report_id = REPORT_ID, options = {}) =>
  createMcpServer({ fetchImpl, ...options }).runTool('verify_public_report', { report_id });

test('verify_public_report reads one exact public report', async () => {
  const calls = [];
  const out = await lookup(async (url, init) => { calls.push([url, init]); return Response.json({ ...REPORT, extra: 'ignored' }); });
  assert.equal(calls.length, 1);
  assert.equal(calls[0][0], 'https://api.8thguard.com/v1/verify/' + REPORT_ID);
  assert.equal(calls[0][1].method, 'GET');
  assert.equal(calls[0][1].redirect, 'error');
  assert.deepEqual(Object.keys(calls[0][1].headers), ['Accept']);
  assert.equal(out.fetched, true);
  assert.equal(out.status, 'issued');
  assert.equal(out.hash, REPORT.hash);
  assert.equal('extra' in out, false);
  for (const status of ['withdrawn', 'expired']) {
    assert.equal((await lookup(async () => Response.json({ ...REPORT, status }))).status, status);
  }
});

test('verify_public_report rejects any inexact ID before a request', async () => {
  let calls = 0;
  const fetchImpl = async () => { calls += 1; return Response.json(REPORT); };
  for (const bad of ['', '8G-W-2026-00001-J', '8g-w-2026-00001-k', ' ' + REPORT_ID, REPORT_ID + '\n', REPORT_ID + '/../../check',
    REPORT_ID + '?x=1', REPORT_ID + '%2f', '../' + REPORT_ID, '8G-X-2026-00001-K', '8G-W-1926-00001-K', null, 7, [REPORT_ID], { toString: () => REPORT_ID }]) {
    await assert.rejects(async () => lookup(fetchImpl, bad), /report_id must be an exact/);
  }
  assert.equal(calls, 0);
});

test('verify_public_report separates not found from every unreadable answer', async () => {
  const missing = await lookup(async () => Response.json({ detail: 'report not found' }, { status: 404 }));
  assert.equal(missing.fetched, true);
  assert.equal(missing.status, 'not_found');
  const unreadable = [
    async () => Response.json({ detail: 'Not Found' }, { status: 404 }),
    async () => new Response('<html>', { status: 404 }),
    async () => Response.json({}, { status: 429 }),
    async () => Response.json({}, { status: 503 }),
    async () => new Response('{bad'),
    async () => Response.json([]),
    async () => Response.json({ ...REPORT, id: '8G-W-2026-00002-I' }),
    async () => Response.json({ ...REPORT, product: 'ready' }),
    async () => Response.json({ ...REPORT, status: 'approved' }),
    async () => Response.json({ ...REPORT, hash: 'short' }),
    async () => Response.json({ ...REPORT, issued_at: 'soon' }),
    async () => { throw new Error('offline'); },
  ];
  for (const fetchImpl of unreadable) {
    const out = await lookup(fetchImpl);
    assert.equal(out.fetched, false);
    assert.equal(out.status, 'unknown');
  }
});

test('verify_public_report cancels an oversized response and times out', async () => {
  let cancelled = false;
  let pulls = 0;
  const big = await lookup(async () => new Response(new ReadableStream({
    pull(controller) { pulls += 1; controller.enqueue(new Uint8Array(40000).fill(0x61)); },
    cancel() { cancelled = true; },
  })));
  assert.equal(big.status, 'unknown');
  assert.match(big.error, /65536-byte limit/);
  assert.equal(cancelled, true);
  assert.ok(pulls <= 4);
  const slow = await lookup((_url, { signal }) => new Promise((_, reject) => {
    signal.addEventListener('abort', () => reject(signal.reason), { once: true });
  }), REPORT_ID, { timeoutMs: 10 });
  assert.equal(slow.status, 'unknown');
  assert.equal(slow.error, 'Report lookup timed out');
});

test('offline verifiers make no request and carry no promotional text', async () => {
  const server = createMcpServer({ fetchImpl: async () => { throw new Error('offline tools must not fetch'); } });
  const outputs = [await server.runTool('hash_evidence_envelope', { envelope: { a: 1 } })];
  for (const name of ['verify_agent_receipt_json', 'verify_watch_receipt_json']) {
    outputs.push(await server.runTool(name, { raw_json: '{}', trusted_keys: {} }));
  }
  assert.doesNotMatch(JSON.stringify(outputs), /upgrade|pricing|buy|subscribe|https?:/i);
  for (const tool of TOOL_DEFINITIONS.filter(t => /^verify_(agent|watch)_receipt|^hash_/.test(t.name))) {
    assert.doesNotMatch(tool.description, /upgrade|pricing|buy|subscribe|USDC/i);
  }
  assert.equal(TOOL_DEFINITIONS.some(t => t.name.includes('detect')), false);
});

test('every npm package ships the root LICENSE and NOTICE', () => {
  const read = path => readFileSync(new URL(path, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  for (const name of ['receipt-verifier', 'mcp-server', 'agentkit-action-provider']) {
    const files = JSON.parse(read('../' + name + '/package.json')).files;
    for (const file of ['LICENSE', 'NOTICE']) {
      assert.ok(files.includes(file));
      assert.equal(read('../' + name + '/' + file), read('../../' + file));
    }
  }
});

test('npm release steps skip live versions and publish each package on its own input', () => {
  const workflow = readFileSync(new URL('../../.github/workflows/release.yml', import.meta.url), 'utf8');
  assert.equal(workflow.match(/npm publish/g).length, 1);
  assert.ok(workflow.includes('npm view "$name@$version" version'));
  assert.ok(workflow.includes('publish_npm_agentkit'));
});
