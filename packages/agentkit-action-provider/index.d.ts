// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aunatron Systems Limited

export interface AgentKitNetwork {
  protocolFamily: string;
  networkId?: string;
  chainId?: string;
}

export interface AgentKitAction<TArgs = Record<string, unknown>> {
  name: string;
  description: string;
  schema: unknown;
  invoke: (args: TArgs) => Promise<string>;
}

export interface EighthGuardActionProviderOptions {
  fetchImpl?: typeof fetch;
  now?: () => Date;
  timeoutMs?: number;
  z?: unknown;
}

export declare const PROVIDER_NAME: 'eighthguard';
export declare const PROVIDER_VERSION: string;
export declare const VERIFIED_REGISTRIES: Readonly<
  Record<
    'celo' | 'base',
    {
      network: string;
      chain_id: number;
      registry: string;
      expected_publisher: string;
      runtime_sha256: string;
      rpc_url: string;
      sourcify_url: string;
      explorer_url: string;
    }
  >
>;

export declare class EighthGuardActionProvider {
  readonly name: 'eighthguard';
  readonly actionProviders: EighthGuardActionProvider[];
  constructor(options?: EighthGuardActionProviderOptions);
  supportsNetwork(network: AgentKitNetwork): boolean;
  getActions(walletProvider?: unknown): AgentKitAction[];
}

export declare function eighthguardActionProvider(
  options?: EighthGuardActionProviderOptions,
): EighthGuardActionProvider;
