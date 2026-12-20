#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aunatron Systems Limited
import {readFile} from 'node:fs/promises';
import {parseStrictJson, verifyReceiptJson} from './index.mjs';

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
  } else if (!args[i].startsWith('-') && !receiptFile) {
    receiptFile = args[i];
  } else if (!args[i].startsWith('-') && !trustFile) {
    trustFile = args[i];
  }
}

if (!receiptFile || !trustFile) {
  throw new Error('Usage: 8thguard-verify <receipt.json> <independently-pinned-keys.json> [--schema <schema>] (or --receipt <file> --keys <file>)');
}

const readText = async (path) => {
  const data = await readFile(path);
  if (data.length > 60000) throw new Error('File exceeds limit');
  return data.toString('utf8');
};

const receiptRaw = await readText(receiptFile);
const trust = parseStrictJson(await readText(trustFile));
const options = expectedSchema ? {allowedSchemas: [expectedSchema]} : {};
const result = verifyReceiptJson(receiptRaw, trust, options);
console.log(JSON.stringify(result));
if (!result.integrity || result.expired) process.exitCode = 1;
