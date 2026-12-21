#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aunatron Systems Limited
import {readFile} from 'node:fs/promises';
import {parseStrictJson, verifyAgentReceiptJson, verifyReceiptJson, verifyWatchReceiptJson} from './index.mjs';

const SUPPORTED_SCHEMAS = new Set(['agent-evidence-receipt.1', 'watch-evidence-receipt.1']);
const args = process.argv.slice(2);
let receiptFile = null;
let trustFile = null;
let expectedSchema = null;
for (let i = 0; i < args.length; i += 1) {
  if (args[i] === '--receipt' && args[i + 1]) {
    receiptFile = args[i + 1];
    i += 1;
  } else if (args[i] === '--keys' && args[i + 1]) {
    trustFile = args[i + 1];
    i += 1;
  } else if (args[i] === '--schema' && args[i + 1]) {
    expectedSchema = args[i + 1];
    i += 1;
  } else if (args[i] === '--agent') {
    expectedSchema = 'agent-evidence-receipt.1';
  } else if (args[i] === '--watch') {
    expectedSchema = 'watch-evidence-receipt.1';
  } else if (!args[i].startsWith('-') && !receiptFile) {
    receiptFile = args[i];
  } else if (!args[i].startsWith('-') && !trustFile) {
    trustFile = args[i];
  }
}

if (!receiptFile || !trustFile) {
  throw new Error('Usage: 8thguard-verify <receipt.json> <independently-pinned-keys.json> [--agent | --watch | --schema <schema>]');
}
if (expectedSchema && !SUPPORTED_SCHEMAS.has(expectedSchema)) {
  throw new Error(`Unsupported --schema value: ${expectedSchema}`);
}

const readText = async (path) => {
  const data = await readFile(path);
  if (data.length > 60000) throw new Error('File exceeds limit');
  return data.toString('utf8');
};

const receiptRaw = await readText(receiptFile);
const trust = parseStrictJson(await readText(trustFile));
const result = expectedSchema === 'agent-evidence-receipt.1'
  ? verifyAgentReceiptJson(receiptRaw, trust)
  : expectedSchema === 'watch-evidence-receipt.1'
    ? verifyWatchReceiptJson(receiptRaw, trust)
    : verifyReceiptJson(receiptRaw, trust);
console.log(JSON.stringify(result));
if (!result.integrity || result.expired) process.exitCode = 1;
