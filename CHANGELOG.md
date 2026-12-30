# Changelog

All notable changes to the 8thGuard Open Verification Toolkit are documented here.

## [0.2.2] - Unreleased

Versions in this release: `@8thguard/mcp-server` `0.2.2`, `@8thguard/agentkit-action-provider` `0.1.1`. `@8thguard/receipt-verifier` and `eighthguard-network-evidence` stay at `0.2.1`.

### Added
* `verify_public_report` in `packages/mcp-server` and `eighthguard_verify_public_report` in `packages/agentkit-action-provider`: read-only lookup of one report ID at `api.8thguard.com`, with a strict ID check, a 65,536-byte response limit and `unknown` for every unreadable answer.
* `docs/agent-base-usdc-flow.md` and `examples/agent-base-usdc`: guide and tested example for one paid Watch check from an agent wallet on Base Mainnet.
* `NOTICE`, and `LICENSE` and `NOTICE` inside the three npm packages. The published `receipt-verifier@0.2.1` tarball predates this change. Its next version will include both files.

### Changed
* The npm release step skips versions that are already published. `@8thguard/agentkit-action-provider` has its own release input.
* The README states which tools contact 8thGuard.

## [0.1.2] - 2026-12-01

### Added
* `packages/mcp-server`: Zero-dependency, read-only Model Context Protocol server (`@8thguard/mcp-server`, stdio JSON-RPC 2.0) exposing `verify_agent_receipt`, `hash_evidence_envelope`, `verify_onchain_anchor` (live read-only Celo `42220` and Base `8453` `EvidenceRegistry.entries` lookup with SSRF guard and fail-closed `unknown` handling), and `decode_erc8021_suffix`, with 5 automated tests (`mcp.test.mjs`).
* `contracts/evidence-registry/scripts/verify-sourcify.mjs`: Reusable Sourcify V2 and Celo Blockscout source-verification CLI (`npm run verify:sourcify`), used to verify live Celo Mainnet (`0x17ECfb9002d4C1f44FF7Ede4663b7Df10372733E`, exact match on Sourcify, Celoscan, and Celo Blockscout) and Base Mainnet (`0x17FdB57Bf78074753F896292f1e7f5fFAD8961b4`, exact match on Sourcify).
* `contracts/evidence-registry`: Added allowlisted `--network celo-mainnet` (chain `42220`, `https://forno.celo.org`) and `--network base-mainnet` (chain `8453`, `https://mainnet.base.org`) support plus optional ERC-8021 Schema 0 Builder Code data-suffix attribution (`scripts/erc8021.mjs`, `--builder-code`) to `scripts/operator.mjs` alongside default `xdc-apothem` (chain `51`), added zero-PII synthetic benchmark anchoring helpers `scripts/celo-demo-deploy.mjs` and `scripts/base-demo-deploy.mjs`, and added self-contained local Anvil chain `42220` and `8453` end-to-end tests (`npm run test:celo`, `npm run test:base`).
* Release readiness: Added executable bin metadata, package files, repository URLs, `npm pack --dry-run` CI checks, Python `>=3.12` compatibility metadata, and manual `.github/workflows/release.yml` for npm and PyPI publishing.

## [0.1.1] - 2026-11-25

### Added
* `packages/network-evidence`: Read-only `ERC-3643` (T-REX) tokenised real-world asset (RWA) preflight inspector (`inspect_erc3643` + `ERC3643_SELECTORS`) checking chain ID, contract bytecode, pause status, `ONCHAINID` identity registry, compliance module, holder freeze status, partial frozen balances, and recipient verification with explicit unknowns and deterministic offline mocked-RPC unit tests (`tests/test_rwa_erc3643.py`).
* `packages/network-evidence/examples/erc3643_rwa_inspect.py`: Standalone CLI example for read-only ERC-3643 RWA token inspection across configured EVM networks (including Base, Celo, Ethereum, and XDC).
* `benchmarks/field-notes/FN-004-erc3643-rwa-freeze-and-identity-gap.json`: Synthetic CC-BY-4.0 benchmark fixture documenting ERC-3643 freeze and recipient identity blind spots.
* `CODE_OF_CONDUCT.md` and Digital Public Good alignment documentation (SDG 4/9/16, platform independence, privacy boundaries, and verifiable DPC Ghana Privacy Seal reference).

## [0.1.0] - 2026-11-24

### Added
* Initial standalone public release extracted cleanly for independent verification and open-source maintenance.
* `packages/receipt-verifier`: Zero-dependency Node 24 / Web Crypto Ed25519 canonical JSON verifier (`cli.mjs`, `index.mjs`) with tamper, expiry, and unknown offline lifecycle tests.
* `packages/network-evidence`: Bounded read-only transaction observation adapters covering 14 EVM, Solana, and Stellar network configurations with offline unit tests and the standalone `examples/vet402_join_verify.py` HTTP 402 settled-4xx verification script.
* `contracts/evidence-registry`: Solidity `0.8.36` opaque SHA-256 commitment and expiry registry under Apache-2.0 with reproducible compilation scripts and Anvil lifecycle tests.
* `benchmarks/field-notes`: Initial 3 CC-BY-4.0 synthetic cross-market failure fixtures (`FN-001` split-rail finality divergence, `FN-002` Solana authority vs. SPL ATA mapping, `FN-003` OWASP ASI06 shared-origin illusion).
* Automated GitHub Actions CI running Node tests, Python pytest suite, contract compilation, and Gitleaks secret scanning on every push and pull request.
