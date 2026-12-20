// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aunatron Systems Limited
import { createHash } from 'node:crypto';
import { canonical, envelopeHash, parseStrictJson, verifyReceipt, verifyReceiptJson } from './lib/receipt.mjs';
import { decodeBuilderCodeSuffix } from './lib/erc8021.mjs';

export const SERVER_INFO = {
  name: '@8thguard/mcp-server',
  version: '0.2.1',
};

const SUPPORTED_PROTOCOLS = ['2025-03-26', '2024-11-05'];
const ENTRIES_SELECTOR = '0x267b6922'; // keccak256("entries(bytes32)")[0:4]
const STATUS_LABELS = ['Missing', 'Active', 'Withdrawn', 'Superseded'];
const WATCH_BASE_USDC_ENDPOINT = 'https://8thguard.com/api/payments/base-usdc';
const MAX_JSON_RESPONSE_BYTES = 65536;
const PINNED_PUBLISHER = '0xdd087033a869249eac276567768977da91608d2f';
const PINNED_RUNTIME_SHA256 = 'fd8a21316a8a14052e0cafc5589496eddbb8938b735e0d7029d17037eb868bd1';

async function readBoundedJson(resp, maxBytes = MAX_JSON_RESPONSE_BYTES) {
  if (typeof resp.text === 'function') {
    const raw = await resp.text();
    if (Buffer.byteLength(raw, 'utf8') > maxBytes) {
      throw new Error('Response exceeded bounded byte limit');
    }
    return JSON.parse(raw);
  }
  return resp.json();
}

export const VERIFIED_REGISTRIES = {
  celo: {
    network: 'celo-mainnet',
    chain_id: 42220,
    registry: '0x17ECfb9002d4C1f44FF7Ede4663b7Df10372733E',
    expected_publisher: PINNED_PUBLISHER,
    runtime_sha256: PINNED_RUNTIME_SHA256,
    rpc_url: 'https://forno.celo.org',
    sourcify_url: 'https://repo.sourcify.dev/42220/0x17ECfb9002d4C1f44FF7Ede4663b7Df10372733E',
    explorer_url: 'https://celoscan.io/address/0x17ECfb9002d4C1f44FF7Ede4663b7Df10372733E#code',
  },
  base: {
    network: 'base-mainnet',
    chain_id: 8453,
    registry: '0x17FdB57Bf78074753F896292f1e7f5fFAD8961b4',
    expected_publisher: PINNED_PUBLISHER,
    runtime_sha256: PINNED_RUNTIME_SHA256,
    rpc_url: 'https://mainnet.base.org',
    sourcify_url: 'https://repo.sourcify.dev/8453/0x17FdB57Bf78074753F896292f1e7f5fFAD8961b4',
    explorer_url: 'https://basescan.org/address/0x17FdB57Bf78074753F896292f1e7f5fFAD8961b4',
  },
};

export const TOOL_DEFINITIONS = [
  {
    name: 'verify_agent_receipt',
    description:
      'Verify a canonical JSON Ed25519 Agent Evidence Receipt (schema agent-evidence-receipt.1) locally offline against independently pinned publisher keys. Never assumes live revocation status offline.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['envelope', 'trusted_keys'],
      properties: {
        envelope: {
          type: 'object',
          description: 'Signed receipt object with exact top-level keys: protected, body, signature.',
        },
        trusted_keys: {
          type: 'object',
          description: 'Independently pinned map of key_id -> base64url-encoded 32-byte Ed25519 public key.',
          additionalProperties: { type: 'string' },
        },
        now_iso: {
          type: 'string',
          description: 'Optional ISO-8601 reference timestamp with timezone for expiry evaluation.',
        },
      },
    },
  },
  {
    name: 'verify_agent_receipt_json',
    description:
      'Verify raw JSON text of an Ed25519 Agent Evidence Receipt offline with strict duplicate-key and floating-point parser enforcement before deserialization.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['raw_json', 'trusted_keys'],
      properties: {
        raw_json: {
          type: 'string',
          description: 'Unparsed UTF-8 JSON string of the signed agent-evidence-receipt.1 envelope.',
        },
        trusted_keys: {
          type: 'object',
          description: 'Independently pinned map of key_id -> base64url-encoded 32-byte Ed25519 public key.',
          additionalProperties: { type: 'string' },
        },
        now_iso: {
          type: 'string',
          description: 'Optional ISO-8601 reference timestamp with timezone for expiry evaluation.',
        },
      },
    },
  },
  {
    name: 'hash_evidence_envelope',
    description:
      'Compute the deterministic canonical JSON string and SHA-256 envelope hash for an 8thGuard receipt or evidence object.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['envelope'],
      properties: {
        envelope: {
          type: 'object',
          description: 'JSON object containing only ASCII printable keys, safe integers, strings, booleans, arrays, objects, or null.',
        },
      },
    },
  },
  {
    name: 'verify_onchain_anchor',
    description:
      'Read-only eth_call check against a deployed EvidenceRegistry.sol contract on Celo Mainnet (42220) or Base Mainnet (8453). Returns onchain digest, publisher, expiry, and status without holding keys or sending transactions.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['network', 'receipt_ref'],
      properties: {
        network: {
          type: 'string',
          enum: ['celo', 'base'],
          description: 'Target mainnet registry (celo = 42220, base = 8453).',
        },
        receipt_ref: {
          type: 'string',
          description: '32-byte hex anchor reference (64 hex chars, with or without 0x prefix).',
        },
        expected_digest: {
          type: 'string',
          description: 'Optional 32-byte hex SHA-256 envelope digest to compare against the onchain commitment.',
        },
        registry_address: {
          type: 'string',
          description: 'Optional override EvidenceRegistry 0x address (defaults to verified Aunatron deployment).',
        },
        rpc_url: {
          type: 'string',
          description: 'Optional HTTPS JSON-RPC URL override (public HTTPS endpoints only).',
        },
      },
    },
  },
  {
    name: 'decode_erc8021_suffix',
    description:
      'Decode an ERC-8021 Schema 0 Builder Code attribution suffix from hex calldata (such as Base attribution code bc_0em9m1ml).',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['calldata'],
      properties: {
        calldata: {
          type: 'string',
          description: 'Even-length 0x-prefixed hex calldata string.',
        },
      },
    },
  },
  {
    name: 'get_watch_usdc_pricing',
    description:
      'Read-only lookup of live 8thGuard Watch self-serve Base Mainnet USDC check pricing (including Quick Agent Check at 0.80 USDC) and current service terms hash before creating an invoice.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {},
    },
  },
];

function isPrivateOrDisallowedHost(hostname) {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!h || h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) return true;
  if (h === '::1' || h.startsWith('fe80:') || h.startsWith('fc') || h.startsWith('fd')) return true;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) {
    const [a, b] = h.split('.').map(Number);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 192 && b === 168) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}

export function validatePublicHttpsRpc(urlString) {
  let parsed;
  try {
    parsed = new URL(urlString);
  } catch {
    throw new Error('Invalid RPC URL');
  }
  if (parsed.protocol !== 'https:') throw new Error('RPC URL must use HTTPS');
  if (parsed.username || parsed.password) throw new Error('RPC URL must not contain embedded credentials');
  if (isPrivateOrDisallowedHost(parsed.hostname)) throw new Error('RPC URL host is not an allowed public endpoint');
  return parsed.toString();
}

function normalizeBytes32(value, label) {
  if (typeof value !== 'string') throw new Error(`${label} must be a 32-byte hex string`);
  const clean = value.startsWith('0x') || value.startsWith('0X') ? value.slice(2) : value;
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) throw new Error(`${label} must be exactly 64 hex characters`);
  return '0x' + clean.toLowerCase();
}

function decodeEntryResult(resultHex) {
  if (typeof resultHex !== 'string' || !/^0x[0-9a-fA-F]{384}$/.test(resultHex)) {
    throw new Error('Unexpected EvidenceRegistry.entries return payload');
  }
  const raw = resultHex.slice(2);
  const slot = (i) => raw.slice(i * 64, (i + 1) * 64);
  const statusCode = Number(BigInt('0x' + slot(4)));
  const validUntil = Number(BigInt('0x' + slot(2)));
  const anchoredAt = Number(BigInt('0x' + slot(3)));
  return {
    digest: '0x' + slot(0).toLowerCase(),
    publisher: '0x' + slot(1).slice(24).toLowerCase(),
    valid_until: validUntil,
    valid_until_iso: validUntil > 0 ? new Date(validUntil * 1000).toISOString() : null,
    anchored_at: anchoredAt,
    anchored_at_iso: anchoredAt > 0 ? new Date(anchoredAt * 1000).toISOString() : null,
    status_code: statusCode,
    status: STATUS_LABELS[statusCode] || 'Unknown',
    superseded_by: '0x' + slot(5).toLowerCase(),
  };
}

function parseRefDate(nowIso, defaultNow) {
  if (nowIso === undefined) return defaultNow();
  const parsed = Date.parse(nowIso);
  if (!Number.isFinite(parsed) || !/(?:Z|[+-]\d\d:\d\d)$/.test(String(nowIso))) {
    throw new Error('now_iso must be a timezone-aware ISO-8601 timestamp');
  }
  return new Date(parsed);
}

export function createMcpServer({ fetchImpl = globalThis.fetch, now = () => new Date(), timeoutMs = 10000 } = {}) {
  async function runTool(name, args) {
    const input = args && typeof args === 'object' && !Array.isArray(args) ? args : {};

    if (name === 'verify_agent_receipt') {
      if (!input.envelope || !input.trusted_keys) {
        throw new Error('Both envelope and trusted_keys are required');
      }
      const refDate = parseRefDate(input.now_iso, now);
      const res = verifyReceipt(input.envelope, input.trusted_keys, { now: refDate });
      return {
        ...res,
        envelope_hash: res.integrity ? envelopeHash(input.envelope) : null,
        boundary_note:
          'Offline Ed25519 verification checks cryptographic integrity, pinned publisher key, and declared validity window only. Live revocation status remains unknown without checking the live service or onchain registry.',
      };
    }

    if (name === 'verify_agent_receipt_json') {
      if (typeof input.raw_json !== 'string' || !input.trusted_keys) {
        throw new Error('Both raw_json string and trusted_keys are required');
      }
      const refDate = parseRefDate(input.now_iso, now);
      let duplicateRejected = false;
      try {
        parseStrictJson(input.raw_json, { allowLegacyFloats: true });
      } catch {
        duplicateRejected = true;
      }
      const res = verifyReceiptJson(input.raw_json, input.trusted_keys, { now: refDate });
      return {
        ...res,
        strict_parse_rejected: duplicateRejected,
        boundary_note:
          'Strict JSON verification rejects duplicate keys and malformed tokens before signature verification, and always keeps offline integrity separate from live revocation status (unknown offline).',
      };
    }

    if (name === 'hash_evidence_envelope') {
      if (!input.envelope || typeof input.envelope !== 'object' || Array.isArray(input.envelope)) {
        throw new Error('envelope object is required');
      }
      const canonicalJson = canonical(input.envelope);
      const byteLen = Buffer.byteLength(canonicalJson);
      if (byteLen > 60000) throw new Error('Canonical envelope exceeds 60000-byte receipt limit');
      const digest = createHash('sha256').update(canonicalJson).digest('hex');
      return {
        envelope_hash: digest,
        envelope_hash_0x: '0x' + digest,
        bytes: byteLen,
        canonical_json: canonicalJson,
      };
    }

    if (name === 'decode_erc8021_suffix') {
      if (typeof input.calldata !== 'string') throw new Error('calldata hex string is required');
      return decodeBuilderCodeSuffix(input.calldata);
    }

    if (name === 'get_watch_usdc_pricing') {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const resp = await fetchImpl(WATCH_BASE_USDC_ENDPOINT, {
          method: 'GET',
          headers: { Accept: 'application/json' },
          signal: controller.signal,
        });
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        const data = await readBoundedJson(resp);
        return {
          endpoint: WATCH_BASE_USDC_ENDPOINT,
          fetched: true,
          ...data,
          boundary_note:
            'Read-only pricing and service terms lookup. 8thGuard never holds custody or private keys; caller wallet retains 100% signing authority.',
        };
      } catch (err) {
        return {
          endpoint: WATCH_BASE_USDC_ENDPOINT,
          fetched: false,
          status: 'unknown',
          error: err.name === 'AbortError' ? 'Pricing request timed out' : err.message,
          boundary_note: 'Endpoint unreachable; availability and current service terms remain explicitly unknown.',
        };
      } finally {
        clearTimeout(timer);
      }
    }

    if (name === 'verify_onchain_anchor') {
      if (!Object.hasOwn(VERIFIED_REGISTRIES, input.network)) {
        throw new Error('network must be "celo" or "base"');
      }
      const defaults = VERIFIED_REGISTRIES[input.network];
      const registry = input.registry_address || defaults.registry;
      if (!/^0x[0-9a-fA-F]{40}$/.test(registry)) throw new Error('Invalid registry_address');
      const receiptRef = normalizeBytes32(input.receipt_ref, 'receipt_ref');
      const expectedDigest = input.expected_digest ? normalizeBytes32(input.expected_digest, 'expected_digest') : null;
      const rpcUrl = input.rpc_url ? validatePublicHttpsRpc(input.rpc_url) : defaults.rpc_url;

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      const isPinnedRegistry = registry.toLowerCase() === defaults.registry.toLowerCase();
      const rpcCall = async (method, params) => {
        const resp = await fetchImpl(rpcUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          signal: controller.signal,
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
        });
        if (!resp.ok) throw new Error(`RPC HTTP ${resp.status}`);
        const json = await readBoundedJson(resp);
        if (json.error || typeof json.result !== 'string') {
          throw new Error(json.error?.message || `RPC ${method} returned no result`);
        }
        return json.result;
      };
      try {
        const [chainHex, codeHex, entriesHex] = await Promise.all([
          rpcCall('eth_chainId', []),
          rpcCall('eth_getCode', [registry, 'latest']),
          rpcCall('eth_call', [{ to: registry, data: ENTRIES_SELECTOR + receiptRef.slice(2) }, 'latest']),
        ]);
        const actualChainId = Number.parseInt(chainHex, 16);
        if (!Number.isSafeInteger(actualChainId) || actualChainId !== defaults.chain_id) {
          throw new Error('RPC chain ID mismatch');
        }
        const cleanCode = codeHex.startsWith('0x') ? codeHex.slice(2) : codeHex;
        if (!cleanCode || cleanCode.replace(/0/g, '') === '') {
          throw new Error('No contract bytecode at registry address');
        }
        const actualCodeSha = createHash('sha256').update(Buffer.from(cleanCode, 'hex')).digest('hex');
        const bytecodeVerified = actualCodeSha === defaults.runtime_sha256;
        if (isPinnedRegistry && !bytecodeVerified) {
          throw new Error('Registry runtime bytecode SHA-256 mismatch');
        }
        const entry = decodeEntryResult(entriesHex);
        const nowSec = Math.floor(now().getTime() / 1000);
        const expired = entry.status === 'Missing' ? null : entry.valid_until <= nowSec;
        const digestMatches = expectedDigest === null ? null : entry.digest === expectedDigest;
        const publisherMatches = entry.status === 'Missing'
          ? null
          : entry.publisher.toLowerCase() === defaults.expected_publisher.toLowerCase();
        return {
          network: defaults.network,
          chain_id: defaults.chain_id,
          registry_address: registry,
          expected_publisher: defaults.expected_publisher,
          receipt_ref: receiptRef,
          rpc_checked: true,
          bytecode_verified: bytecodeVerified,
          ...entry,
          publisher_matches: publisherMatches,
          expired,
          digest_matches: digestMatches,
          boundary_note:
            'Read-only onchain observation only. An Active onchain entry does not guarantee absence of off-chain service withdrawal or protocol reorg, and historical commitments with expired=true are no longer within their initial validity window.',
          sourcify_url: isPinnedRegistry ? defaults.sourcify_url : null,
        };
      } catch (err) {
        return {
          network: defaults.network,
          chain_id: defaults.chain_id,
          registry_address: registry,
          expected_publisher: defaults.expected_publisher,
          receipt_ref: receiptRef,
          rpc_checked: false,
          bytecode_verified: false,
          status: 'unknown',
          publisher_matches: null,
          expired: null,
          digest_matches: null,
          error: err.name === 'AbortError' ? 'RPC request timed out' : err.message,
          boundary_note:
            'RPC lookup failed; status remains explicitly unknown. Unreachable evidence never establishes validity or safety.',
        };
      } finally {
        clearTimeout(timer);
      }
    }

    throw new Error(`Unknown tool: ${name}`);
  }

  async function handleMessage(msg) {
    if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
      return {
        jsonrpc: '2.0',
        id: msg?.id ?? null,
        error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request' },
      };
    }

    const { id, method, params } = msg;
    const isNotification = id === undefined;

    if (method === 'notifications/initialized') {
      return null;
    }

    if (method === 'initialize') {
      const requested = params?.protocolVersion;
      const protocolVersion = SUPPORTED_PROTOCOLS.includes(requested) ? requested : SUPPORTED_PROTOCOLS[0];
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion,
          capabilities: { tools: {} },
          serverInfo: SERVER_INFO,
          instructions:
            '8thGuard read-only verification MCP server. Never requests private keys, never moves funds, and always keeps offline integrity separate from live revocation status.',
        },
      };
    }

    if (method === 'ping') {
      return isNotification ? null : { jsonrpc: '2.0', id, result: {} };
    }

    if (method === 'tools/list') {
      return { jsonrpc: '2.0', id, result: { tools: TOOL_DEFINITIONS } };
    }

    if (method === 'tools/call') {
      const toolName = params?.name;
      if (typeof toolName !== 'string') {
        return { jsonrpc: '2.0', id, error: { code: -32602, message: 'Missing tool name' } };
      }
      if (!TOOL_DEFINITIONS.some((t) => t.name === toolName)) {
        return { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown tool: ${toolName}` } };
      }
      try {
        const output = await runTool(toolName, params?.arguments);
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(output, null, 2) }],
            structuredContent: output,
            isError: false,
          },
        };
      } catch (err) {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify({ error: err.message }) }],
            isError: true,
          },
        };
      }
    }

    if (isNotification) return null;
    return {
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    };
  }

  return { handleMessage, runTool };
}
