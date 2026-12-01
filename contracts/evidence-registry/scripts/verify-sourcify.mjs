// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aunatron Systems Limited
import { readFile } from 'node:fs/promises';

const CHAINS = {
  'celo-mainnet': { chainId: '42220', blockscout: 'https://celo.blockscout.com' },
  'base-mainnet': { chainId: '8453', blockscout: 'https://base.blockscout.com' },
  'xdc-apothem': { chainId: '51', blockscout: null },
};

const args = process.argv.slice(2);
const option = (name) => {
  const i = args.indexOf(name);
  return i < 0 ? undefined : args[i + 1];
};

const chainArg = option('--chain') || 'celo-mainnet';
const address = option('--address');
const skipBlockscout = args.includes('--skip-blockscout');

if (!address || !/^0x[0-9a-fA-F]{40}$/.test(address)) {
  throw new Error('Usage: node scripts/verify-sourcify.mjs --chain <celo-mainnet|base-mainnet|chainId> --address 0x...');
}

const chainMeta = Object.hasOwn(CHAINS, chainArg)
  ? CHAINS[chainArg]
  : (/^\d+$/.test(chainArg) ? { chainId: chainArg, blockscout: null } : null);

if (!chainMeta) {
  throw new Error(`Unsupported chain: ${chainArg}`);
}

const artifact = JSON.parse(await readFile(new URL('../artifacts/EvidenceRegistry.json', import.meta.url), 'utf8'));
const stdInput = JSON.parse(await readFile(new URL('../artifacts/standard-input.json', import.meta.url), 'utf8'));
const compilerShort = artifact.compiler.replace('.Emscripten.clang', '');

const submit = await fetch(`https://sourcify.dev/server/v2/verify/${chainMeta.chainId}/${address}`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    stdJsonInput: stdInput,
    compilerVersion: compilerShort,
    contractIdentifier: 'EvidenceRegistry.sol:EvidenceRegistry',
  }),
});
const submitBody = await submit.json().catch(() => ({ rawStatus: submit.status }));

let pollResult = submitBody;
if (submit.status === 202 && submitBody.verificationId) {
  for (let i = 0; i < 15; i += 1) {
    await new Promise((r) => setTimeout(r, 1200));
    const poll = await fetch(`https://sourcify.dev/server/v2/verify/${submitBody.verificationId}`);
    pollResult = await poll.json().catch(() => ({ rawStatus: poll.status }));
    if (pollResult.isJobCompleted) break;
  }
}

let blockscoutResult = null;
if (!skipBlockscout && chainMeta.blockscout) {
  try {
    const fd = new FormData();
    fd.append('compiler_version', 'v' + compilerShort);
    fd.append('license_type', 'apache_2_0');
    fd.append('contract_name', 'EvidenceRegistry');
    fd.append('autodetect_constructor_args', 'true');
    fd.append('files[0]', new Blob([JSON.stringify(stdInput)], { type: 'application/json' }), 'standard-input.json');
    const r = await fetch(`${chainMeta.blockscout}/api/v2/smart-contracts/${address}/verification/via/standard-input`, {
      method: 'POST',
      body: fd,
    });
    blockscoutResult = { status: r.status, ok: r.ok };
  } catch (err) {
    blockscoutResult = { status: 0, ok: false, error: err.message };
  }
}

const summary = {
  chain_id: chainMeta.chainId,
  address,
  compiler: compilerShort,
  sourcify_status: submit.status,
  sourcify_match: pollResult?.contract?.match || pollResult?.match || null,
  sourcify_url: `https://repo.sourcify.dev/${chainMeta.chainId}/${address}`,
  blockscout: blockscoutResult,
};

console.log(JSON.stringify(summary, null, 2));
if (submit.status !== 409 && !['exact_match', 'match'].includes(summary.sourcify_match)) {
  process.exitCode = 1;
}
