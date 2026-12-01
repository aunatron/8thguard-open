#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aunatron Systems Limited
import { createInterface } from 'node:readline';
import { createMcpServer } from './server.mjs';

const server = createMcpServer();
const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on('line', async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    process.stdout.write(
      JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n',
    );
    return;
  }
  try {
    const response = await server.handleMessage(parsed);
    if (response !== null) {
      process.stdout.write(JSON.stringify(response) + '\n');
    }
  } catch (err) {
    process.stderr.write(`[8thguard-mcp] internal error: ${err.message}\n`);
    if (parsed?.id !== undefined) {
      process.stdout.write(
        JSON.stringify({ jsonrpc: '2.0', id: parsed.id, error: { code: -32603, message: 'Internal error' } }) + '\n',
      );
    }
  }
});
