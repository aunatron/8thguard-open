// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aunatron Systems Limited
import {createHash, createPublicKey, verify as verifySignature} from 'node:crypto';

const domain = Buffer.from('8thGuard Agent Evidence Receipt v1\0');
const watchDomain = Buffer.from('8thGuard Watch Evidence Receipt v1\0');
const SCHEMA_DOMAINS = {
  'agent-evidence-receipt.1': domain,
  'watch-evidence-receipt.1': watchDomain,
};
const DEFAULT_ALLOWED_SCHEMAS = ['agent-evidence-receipt.1', 'watch-evidence-receipt.1'];
const MAX_ENVELOPE_BYTES = 60000;
const MAX_NESTING_DEPTH = 20;
const KEY_ID_RE = /^[A-Za-z0-9_.-]{1,80}$/;
const ASCII_KEY_RE = /^[\x20-\x7e]+$/;
const LONE_SURROGATE_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u;

/**
 * Zero-dependency RFC 8259 JSON parser that rejects duplicate object keys at every nesting level.
 * Strict mode rejects floating-point tokens (`1.0`, `1.5`, `1e2`, `-0`) outright; `allowLegacyFloats`
 * preserves pre-fix v1 Python float tokens only for backward verification of historical v1 receipts.
 */
export function parseStrictJson(raw, {maxBytes = MAX_ENVELOPE_BYTES, allowLegacyFloats = false} = {}) {
  if (typeof raw !== 'string') throw new Error('JSON input must be a string');
  if (Buffer.byteLength(raw, 'utf8') > maxBytes) throw new Error('JSON input exceeds size limit');
  let pos = 0;
  const len = raw.length;
  const legacyNumberTokens = new Map();

  const skipWs = () => {
    while (pos < len) {
      const c = raw.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) pos += 1;
      else break;
    }
  };

  const parseString = () => {
    if (raw.charCodeAt(pos) !== 0x22) throw new Error('Expected string');
    const start = pos;
    pos += 1;
    while (pos < len) {
      const ch = raw.charCodeAt(pos);
      if (ch === 0x22) {
        pos += 1;
        return JSON.parse(raw.slice(start, pos));
      }
      if (ch === 0x5c) {
        pos += 2;
        continue;
      }
      if (ch < 0x20) throw new Error('Unescaped control character in JSON string');
      pos += 1;
    }
    throw new Error('Unterminated JSON string');
  };

  const parseValue = (depth, path) => {
    if (depth > MAX_NESTING_DEPTH) throw new Error('Receipt nesting exceeds limit');
    skipWs();
    if (pos >= len) throw new Error('Unexpected end of JSON');
    const ch = raw[pos];
    if (ch === '{') {
      pos += 1;
      skipWs();
      const obj = {};
      if (raw[pos] === '}') {
        pos += 1;
        return obj;
      }
      while (true) {
        skipWs();
        const key = parseString();
        if (Object.hasOwn(obj, key)) throw new Error(`Duplicate JSON key: ${key}`);
        skipWs();
        if (raw[pos] !== ':') throw new Error('Expected colon after object key');
        pos += 1;
        obj[key] = parseValue(depth + 1, `${path}.${JSON.stringify(key)}`);
        skipWs();
        if (raw[pos] === ',') {
          pos += 1;
          continue;
        }
        if (raw[pos] === '}') {
          pos += 1;
          return obj;
        }
        throw new Error('Expected comma or closing brace');
      }
    }
    if (ch === '[') {
      pos += 1;
      skipWs();
      const arr = [];
      if (raw[pos] === ']') {
        pos += 1;
        return arr;
      }
      let idx = 0;
      while (true) {
        arr.push(parseValue(depth + 1, `${path}[${idx}]`));
        idx += 1;
        skipWs();
        if (raw[pos] === ',') {
          pos += 1;
          continue;
        }
        if (raw[pos] === ']') {
          pos += 1;
          return arr;
        }
        throw new Error('Expected comma or closing bracket');
      }
    }
    if (ch === '"') return parseString();
    if (raw.startsWith('true', pos)) { pos += 4; return true; }
    if (raw.startsWith('false', pos)) { pos += 5; return false; }
    if (raw.startsWith('null', pos)) { pos += 4; return null; }
    const numMatch = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(raw.slice(pos));
    if (numMatch) {
      const token = numMatch[0];
      pos += token.length;
      const num = Number(token);
      if (!Number.isFinite(num)) throw new Error('Non-finite JSON number');
      const isFloatToken = /[.eE]/.test(token);
      if (isFloatToken) {
        if (!allowLegacyFloats) throw new Error('Floating-point numbers are not permitted in strict canonical JSON');
        legacyNumberTokens.set(path, token);
      } else if (Object.is(num, -0) || !Number.isSafeInteger(num)) {
        throw new Error('Unsupported integer value');
      }
      return num;
    }
    throw new Error('Unexpected JSON token');
  };

  const value = parseValue(0, '$');
  skipWs();
  if (pos !== len) throw new Error('Trailing characters after JSON value');
  return allowLegacyFloats ? {value, legacyNumberTokens} : value;
}

export function canonical(value, depth = 0) {
  if (depth > MAX_NESTING_DEPTH) throw new Error('Receipt nesting exceeds limit');
  if (value === null || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'string') {
    if (LONE_SURROGATE_RE.test(value)) throw new Error('Invalid Unicode');
    return JSON.stringify(value);
  }
  if (typeof value === 'number' && Number.isSafeInteger(value) && !Object.is(value, -0)) return String(value);
  if (Array.isArray(value)) return '[' + value.map((v) => canonical(v, depth + 1)).join(',') + ']';
  if (value && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype) {
    const keys = Object.keys(value).sort();
    if (keys.some((k) => !ASCII_KEY_RE.test(k))) throw new Error('Unsupported field name');
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonical(value[k], depth + 1)).join(',') + '}';
  }
  throw new Error('Unsupported receipt value');
}

function canonicalLegacyV1(value, legacyTokens, depth = 0, path = '$') {
  if (depth > MAX_NESTING_DEPTH) throw new Error('Receipt nesting exceeds limit');
  if (value === null || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'string') {
    if (LONE_SURROGATE_RE.test(value)) throw new Error('Invalid Unicode');
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('Unsupported receipt value');
    if (legacyTokens?.has(path)) return legacyTokens.get(path);
    if (Number.isSafeInteger(value) && !Object.is(value, -0)) return String(value);
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return '[' + value.map((v, i) => canonicalLegacyV1(v, legacyTokens, depth + 1, `${path}[${i}]`)).join(',') + ']';
  if (value && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype) {
    const keys = Object.keys(value).sort();
    if (keys.some((k) => !ASCII_KEY_RE.test(k))) throw new Error('Unsupported field name');
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalLegacyV1(value[k], legacyTokens, depth + 1, `${path}.${JSON.stringify(k)}`)).join(',') + '}';
  }
  throw new Error('Unsupported receipt value');
}

export function envelopeHash(envelope) {
  return createHash('sha256').update(canonical(envelope)).digest('hex');
}

export function watchSubjectCommitment(chain, value, salt) {
  if (typeof chain !== 'string' || typeof value !== 'string' || typeof salt !== 'string' || !/^[0-9a-f]{32}$/.test(salt)) {
    throw new Error('Invalid Watch subject commitment inputs');
  }
  const normalized = chain === 'none' || chain.startsWith('evm:') ? value.trim().toLowerCase() : value.trim();
  return createHash('sha256').update(`watch-subject.1:${chain}:${normalized}:${salt}`, 'utf8').digest('hex');
}

function decode(value, length) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('Invalid encoding');
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.length !== length || bytes.toString('base64url') !== value) throw new Error('Invalid encoding');
  return bytes;
}

function verifyInternal(envelope, trustedKeys, {now = new Date(), legacyTokens = null, allowedSchemas = DEFAULT_ALLOWED_SCHEMAS} = {}) {
  const result = {
    schema: null,
    integrity: false,
    trusted_publisher: false,
    expired: null,
    current_status: 'unknown',
    status_checked: false,
    valid_current_receipt: false,
  };
  try {
    if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) throw new Error('Invalid envelope');
    if (Object.keys(envelope).sort().join(',') !== 'body,protected,signature') throw new Error('Invalid envelope');
    const {protected: header, body} = envelope;
    if (!header || typeof header !== 'object' || Array.isArray(header) || !body || typeof body !== 'object' || Array.isArray(body)) {
      throw new Error('Invalid envelope');
    }
    if (
      Object.keys(header).sort().join(',') !== 'algorithm,key_id,schema'
      || header.algorithm !== 'Ed25519'
      || typeof header.schema !== 'string'
      || !Object.hasOwn(SCHEMA_DOMAINS, header.schema)
      || typeof header.key_id !== 'string'
      || !KEY_ID_RE.test(header.key_id)
    ) {
      throw new Error('Unsupported receipt');
    }
    result.schema = header.schema;
    if (!Array.isArray(allowedSchemas) || !allowedSchemas.includes(header.schema)) {
      result.error_code = 'wrong_artifact_schema';
      throw new Error('Receipt schema not permitted for this verification target');
    }
    const useLegacy = Boolean(legacyTokens && legacyTokens.size > 0);
    if (useLegacy && header.schema !== 'agent-evidence-receipt.1') {
      throw new Error('Floating-point numbers are not permitted in strict canonical receipts');
    }
    let serializedEnvelope;
    try {
      serializedEnvelope = useLegacy ? canonicalLegacyV1(envelope, legacyTokens) : canonical(envelope);
    } catch {
      if (header.schema !== 'agent-evidence-receipt.1') throw new Error('Invalid canonical envelope');
      serializedEnvelope = canonicalLegacyV1(envelope, legacyTokens);
    }
    if (Buffer.byteLength(serializedEnvelope, 'utf8') > MAX_ENVELOPE_BYTES) throw new Error('Invalid envelope');
    if (!trustedKeys || typeof trustedKeys !== 'object' || !Object.hasOwn(trustedKeys, header.key_id)) {
      throw new Error('Publisher not independently pinned');
    }
    const publicBytes = decode(trustedKeys[header.key_id], 32);
    const key = createPublicKey({
      key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), publicBytes]),
      format: 'der',
      type: 'spki',
    });
    result.trusted_publisher = true;
    const signingObj = {protected: header, body};
    let signingCanonical;
    if (useLegacy) {
      signingCanonical = canonicalLegacyV1(signingObj, legacyTokens);
    } else {
      try {
        signingCanonical = canonical(signingObj);
      } catch {
        if (header.schema !== 'agent-evidence-receipt.1') throw new Error('Invalid canonical signing input');
        signingCanonical = canonicalLegacyV1(signingObj, legacyTokens);
      }
    }
    const schemaDomain = SCHEMA_DOMAINS[header.schema];
    if (!verifySignature(null, Buffer.concat([schemaDomain, Buffer.from(signingCanonical, 'utf8')]), key, decode(envelope.signature, 64))) {
      throw new Error('Invalid signature');
    }
    const issued = Date.parse(body.issued_at);
    const expires = Date.parse(body.expires_at);
    const aware = (v) => typeof v === 'string' && /(?:Z|[+-]\d\d:\d\d)$/.test(v);
    if (!aware(body.issued_at) || !aware(body.expires_at) || !Number.isFinite(issued) || !Number.isFinite(expires) || issued > now.getTime() || expires <= issued) {
      throw new Error('Invalid validity interval');
    }
    result.expired = expires <= now.getTime();
    result.integrity = true;
  } catch {
    /* Deliberately return an unknown lifecycle; offline content cannot establish it. */
  }
  return result;
}

export function verifyReceipt(envelope, trustedKeys, {now = new Date(), allowedSchemas = DEFAULT_ALLOWED_SCHEMAS} = {}) {
  return verifyInternal(envelope, trustedKeys, {now, allowedSchemas});
}

export function verifyAgentReceipt(envelope, trustedKeys, {now = new Date()} = {}) {
  return verifyInternal(envelope, trustedKeys, {now, allowedSchemas: ['agent-evidence-receipt.1']});
}

export function verifyWatchReceipt(envelope, trustedKeys, {now = new Date()} = {}) {
  return verifyInternal(envelope, trustedKeys, {now, allowedSchemas: ['watch-evidence-receipt.1']});
}

export function verifyReceiptJson(
  rawJson,
  trustedKeys,
  {now = new Date(), allowedSchemas = DEFAULT_ALLOWED_SCHEMAS, allowLegacyFloats = true} = {},
) {
  const permitLegacyFloats = Boolean(allowLegacyFloats) && Array.isArray(allowedSchemas) && allowedSchemas.includes('agent-evidence-receipt.1');
  try {
    const parsedOut = parseStrictJson(rawJson, {allowLegacyFloats: permitLegacyFloats});
    const value = permitLegacyFloats ? parsedOut.value : parsedOut;
    const legacyNumberTokens = permitLegacyFloats ? parsedOut.legacyNumberTokens : new Map();
    const res = verifyInternal(value, trustedKeys, {now, legacyTokens: legacyNumberTokens, allowedSchemas});
    const hash = res.integrity
      ? createHash('sha256').update(
          legacyNumberTokens.size > 0 ? canonicalLegacyV1(value, legacyNumberTokens) : canonical(value),
          'utf8',
        ).digest('hex')
      : null;
    return {...res, envelope_hash: hash};
  } catch {
    return {
      schema: null,
      integrity: false,
      trusted_publisher: false,
      expired: null,
      current_status: 'unknown',
      status_checked: false,
      valid_current_receipt: false,
      envelope_hash: null,
    };
  }
}

export function verifyAgentReceiptJson(rawJson, trustedKeys, {now = new Date()} = {}) {
  return verifyReceiptJson(rawJson, trustedKeys, {
    now,
    allowedSchemas: ['agent-evidence-receipt.1'],
    allowLegacyFloats: true,
  });
}

export function verifyWatchReceiptJson(rawJson, trustedKeys, {now = new Date()} = {}) {
  return verifyReceiptJson(rawJson, trustedKeys, {
    now,
    allowedSchemas: ['watch-evidence-receipt.1'],
    allowLegacyFloats: false,
  });
}
