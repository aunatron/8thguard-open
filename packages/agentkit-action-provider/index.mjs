// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aunatron Systems Limited
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { createMcpServer, TOOL_DEFINITIONS, VERIFIED_REGISTRIES } from './lib/mcp-core/server.mjs';

export const PROVIDER_NAME = 'eighthguard';
export const PROVIDER_VERSION = '0.1.1';
export { VERIFIED_REGISTRIES };

function tryResolveZod(explicitZod) {
  if (explicitZod && typeof explicitZod.object === 'function') {
    return explicitZod;
  }
  const loaders = [
    () => createRequire(join(process.cwd(), 'package.json'))('zod'),
    () => createRequire(import.meta.url)('zod'),
  ];
  for (const load of loaders) {
    try {
      const mod = load();
      const candidate = mod?.z ?? mod?.default ?? mod;
      if (candidate && typeof candidate.object === 'function') {
        return candidate;
      }
    } catch {
      // Fall through when zod is not installed in a standalone offline runtime.
    }
  }
  return null;
}

function makeFallbackSchema(name, jsonSchema, validateFn) {
  return {
    _eighthguardFallbackSchema: true,
    name,
    jsonSchema,
    parse(input) {
      return validateFn(input);
    },
    safeParse(input) {
      try {
        return { success: true, data: validateFn(input) };
      } catch (error) {
        return { success: false, error };
      }
    },
  };
}

function requirePlainObject(value, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label} must be a plain object`);
  }
  return value;
}

function requireString(value, label) {
  if (typeof value !== 'string' || !value.length) {
    throw new Error(`${label} must be a non-empty string`);
  }
  return value;
}

function requireStringRecord(value, label) {
  const obj = requirePlainObject(value, label);
  for (const [k, v] of Object.entries(obj)) {
    if (typeof k !== 'string' || typeof v !== 'string') {
      throw new Error(`${label} must map string key IDs to base64url Ed25519 public key strings`);
    }
  }
  return obj;
}

function buildSchemas(z) {
  if (z) {
    const trustedKeysField = z
      .record(z.string(), z.string())
      .describe('Independently pinned map of key_id to base64url-encoded 32-byte Ed25519 public key.');
    const nowIsoField = z
      .string()
      .optional()
      .describe('Optional timezone-aware ISO-8601 reference timestamp for expiry evaluation.');

    return {
      verifyAgentReceipt: z
        .object({
          raw_json: z
            .string()
            .min(2)
            .describe('Unparsed UTF-8 JSON string of the signed agent-evidence-receipt.1 envelope.'),
          trusted_keys: trustedKeysField,
          now_iso: nowIsoField,
        })
        .strict(),

      verifyWatchReceipt: z
        .object({
          raw_json: z
            .string()
            .min(2)
            .describe('Unparsed UTF-8 JSON string of the signed watch-evidence-receipt.1 envelope.'),
          trusted_keys: trustedKeysField,
          now_iso: nowIsoField,
        })
        .strict(),

      verifyOnchainAnchor: z
        .object({
          network: z
            .enum(['base', 'celo'])
            .describe('Target mainnet EvidenceRegistry network (base = 8453, celo = 42220).'),
          receipt_ref: z
            .string()
            .min(64)
            .describe('32-byte hex anchor reference (64 hex characters, with or without 0x prefix).'),
          expected_digest: z
            .string()
            .optional()
            .describe('Optional 32-byte hex SHA-256 envelope digest to compare against the onchain commitment.'),
          registry_address: z
            .string()
            .optional()
            .describe('Optional 0x EvidenceRegistry address override (defaults to Aunatron pinned deployment).'),
          rpc_url: z
            .string()
            .optional()
            .describe('Optional public HTTPS JSON-RPC URL override (observation only).'),
        })
        .strict(),

      hashEnvelope: z
        .object({
          envelope_json: z
            .string()
            .min(2)
            .describe('UTF-8 JSON string of an 8thGuard receipt or evidence object to canonicalize and SHA-256 hash.'),
        })
        .strict(),

      getWatchUsdcPricing: z.object({}).strict(),

      verifyPublicReport: z
        .object({
          report_id: z
            .string()
            .min(17)
            .describe('Exact 8thGuard report ID as printed on the report, for example 8G-W-2026-00001-K.'),
        })
        .strict(),

      decodeErc8021Suffix: z
        .object({
          calldata: z
            .string()
            .min(2)
            .describe('Even-length 0x-prefixed hex calldata string containing an optional ERC-8021 Schema 0 suffix.'),
        })
        .strict(),
    };
  }

  const byTool = Object.fromEntries(TOOL_DEFINITIONS.map((t) => [t.name, t.inputSchema]));
  return {
    verifyAgentReceipt: makeFallbackSchema('verifyAgentReceipt', byTool.verify_agent_receipt_json, (input) => {
      const obj = requirePlainObject(input, 'arguments');
      return {
        raw_json: requireString(obj.raw_json, 'raw_json'),
        trusted_keys: requireStringRecord(obj.trusted_keys, 'trusted_keys'),
        ...(obj.now_iso !== undefined ? { now_iso: requireString(obj.now_iso, 'now_iso') } : {}),
      };
    }),
    verifyWatchReceipt: makeFallbackSchema('verifyWatchReceipt', byTool.verify_watch_receipt_json, (input) => {
      const obj = requirePlainObject(input, 'arguments');
      return {
        raw_json: requireString(obj.raw_json, 'raw_json'),
        trusted_keys: requireStringRecord(obj.trusted_keys, 'trusted_keys'),
        ...(obj.now_iso !== undefined ? { now_iso: requireString(obj.now_iso, 'now_iso') } : {}),
      };
    }),
    verifyOnchainAnchor: makeFallbackSchema('verifyOnchainAnchor', byTool.verify_onchain_anchor, (input) => {
      const obj = requirePlainObject(input, 'arguments');
      if (obj.network !== 'base' && obj.network !== 'celo') {
        throw new Error('network must be "base" or "celo"');
      }
      return {
        network: obj.network,
        receipt_ref: requireString(obj.receipt_ref, 'receipt_ref'),
        ...(obj.expected_digest !== undefined ? { expected_digest: requireString(obj.expected_digest, 'expected_digest') } : {}),
        ...(obj.registry_address !== undefined ? { registry_address: requireString(obj.registry_address, 'registry_address') } : {}),
        ...(obj.rpc_url !== undefined ? { rpc_url: requireString(obj.rpc_url, 'rpc_url') } : {}),
      };
    }),
    hashEnvelope: makeFallbackSchema(
      'hashEnvelope',
      {
        type: 'object',
        additionalProperties: false,
        required: ['envelope_json'],
        properties: {
          envelope_json: { type: 'string' },
        },
      },
      (input) => {
        const obj = requirePlainObject(input, 'arguments');
        return { envelope_json: requireString(obj.envelope_json, 'envelope_json') };
      },
    ),
    getWatchUsdcPricing: makeFallbackSchema('getWatchUsdcPricing', byTool.get_watch_usdc_pricing, (input) => {
      if (input === undefined || input === null) return {};
      return requirePlainObject(input, 'arguments');
    }),
    verifyPublicReport: makeFallbackSchema('verifyPublicReport', byTool.verify_public_report, (input) => {
      const obj = requirePlainObject(input, 'arguments');
      return { report_id: requireString(obj.report_id, 'report_id') };
    }),
    decodeErc8021Suffix: makeFallbackSchema('decodeErc8021Suffix', byTool.decode_erc8021_suffix, (input) => {
      const obj = requirePlainObject(input, 'arguments');
      return { calldata: requireString(obj.calldata, 'calldata') };
    }),
  };
}

/**
 * Strictly read-only, non-custodial Coinbase AgentKit ActionProvider for 8thGuard.
 * Never requests private keys, never invokes WalletProvider signing methods, and
 * keeps offline cryptographic integrity separate from live revocation status.
 */
export class EighthGuardActionProvider {
  constructor({ fetchImpl = globalThis.fetch, now = () => new Date(), timeoutMs = 10000, z } = {}) {
    this.name = PROVIDER_NAME;
    this.actionProviders = [];
    this._zod = tryResolveZod(z);
    this._schemas = buildSchemas(this._zod);
    this._core = createMcpServer({ fetchImpl, now, timeoutMs });
  }

  /**
   * 8thGuard verification actions are strictly read-only and never sign or submit
   * wallet transactions, so they work across EVM and SVM AgentKit networks.
   */
  supportsNetwork(network) {
    if (!network || typeof network !== 'object') return false;
    if (typeof network.protocolFamily === 'string' && network.protocolFamily.length > 0) {
      return true;
    }
    if (typeof network.networkId === 'string' && network.networkId.length > 0) {
      return true;
    }
    return false;
  }

  /**
   * Returns AgentKit Action[] definitions without touching or retaining walletProvider keys.
   */
  getActions(_walletProvider) {
    const core = this._core;
    const schemas = this._schemas;

    const wrap = (schema, handler) => async (rawArgs) => {
      const parsed = schema.parse(rawArgs ?? {});
      const result = await handler(parsed);
      return JSON.stringify(result);
    };

    return [
      {
        name: 'eighthguard_verify_agent_receipt',
        description:
          'Verify a raw UTF-8 JSON Ed25519 Agent Evidence Receipt (strictly agent-evidence-receipt.1) offline with duplicate-key rejection against independently pinned publisher keys. Live revocation status remains explicitly unknown offline.',
        schema: schemas.verifyAgentReceipt,
        invoke: wrap(schemas.verifyAgentReceipt, (args) => core.runTool('verify_agent_receipt_json', args)),
      },
      {
        name: 'eighthguard_verify_watch_receipt',
        description:
          'Verify a raw UTF-8 JSON Ed25519 Watch Evidence Receipt (strictly watch-evidence-receipt.1) offline with strict integer-only and duplicate-key checks. Advisory point-in-time observation receipt only; never establishes human approval, mandate authority, or counterparty safety.',
        schema: schemas.verifyWatchReceipt,
        invoke: wrap(schemas.verifyWatchReceipt, (args) => core.runTool('verify_watch_receipt_json', args)),
      },
      {
        name: 'eighthguard_verify_onchain_anchor',
        description:
          'Read-only eth_call check against Sourcify-verified EvidenceRegistry on Base Mainnet (8453) or Celo Mainnet (42220) with bytecode SHA-256 verification and bounded 64 KiB JSON responses. Never signs or sends transactions.',
        schema: schemas.verifyOnchainAnchor,
        invoke: wrap(schemas.verifyOnchainAnchor, (args) => core.runTool('verify_onchain_anchor', args)),
      },
      {
        name: 'eighthguard_hash_evidence_envelope',
        description:
          'Compute the deterministic 8thGuard canonical JSON string and SHA-256 envelope hash for a JSON receipt or evidence object.',
        schema: schemas.hashEnvelope,
        invoke: wrap(schemas.hashEnvelope, (args) => {
          const envelope = JSON.parse(args.envelope_json);
          return core.runTool('hash_evidence_envelope', { envelope });
        }),
      },
      {
        name: 'eighthguard_get_watch_usdc_pricing',
        description:
          'Read-only lookup of live 8thGuard Watch self-serve Base Mainnet USDC check pricing (0.80 USDC Quick Agent Check) and current service terms hash before requesting a check invoice.',
        schema: schemas.getWatchUsdcPricing,
        invoke: wrap(schemas.getWatchUsdcPricing, () => core.runTool('get_watch_usdc_pricing', {})),
      },
      {
        name: 'eighthguard_verify_public_report',
        description:
          'Read-only lookup of one 8thGuard report ID at api.8thguard.com. Returns published issuance metadata and status, or unknown when the service cannot be read. Never confirms report contents or subject safety.',
        schema: schemas.verifyPublicReport,
        invoke: wrap(schemas.verifyPublicReport, (args) => core.runTool('verify_public_report', args)),
      },
      {
        name: 'eighthguard_decode_erc8021_suffix',
        description:
          'Decode an ERC-8021 Schema 0 Builder Code attribution suffix (such as bc_0em9m1ml) from 0x-prefixed hex calldata.',
        schema: schemas.decodeErc8021Suffix,
        invoke: wrap(schemas.decodeErc8021Suffix, (args) => core.runTool('decode_erc8021_suffix', args)),
      },
    ];
  }
}

export function eighthguardActionProvider(options = {}) {
  return new EighthGuardActionProvider(options);
}
