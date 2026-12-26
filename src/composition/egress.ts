import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  startEgressProxy,
  type EgressAttempt,
  type Resolve,
} from '../adapters/sandbox/egress-proxy.js';
import {
  EGRESS_HOSTS_VARIABLE,
  EGRESS_VARIABLE,
  egressHostList,
  formatAuthority,
  PROXY_VARIABLES,
  proxyVariables,
  registryHosts,
  upstreamFrom,
  WITHDRAWN_VARIABLES,
  type EgressRules,
} from '../domain/egress.js';
import type { LockedPackage } from '../domain/lockfile.js';
import type { SandboxPlatform } from '../domain/os-sandbox.js';

/**
 * Starting the egress proxy for a sandboxed run, and pointing the run at it.
 *
 * On macOS the proxy is a loopback port, which the sandbox leaves reachable.
 * On Linux the sandbox has a network namespace of its own, so the proxy
 * listens on a unix socket and a bridge inside the sandbox turns that back
 * into a loopback port (see `egress-bridge.ts`).
 */

/** Variables held back from the bridge and given to the command it runs. */
const BRIDGE_HELD = 'DEPHAWK_BRIDGE_HELD';
const HELD_FROM_BRIDGE: readonly string[] = ['NODE_OPTIONS', 'BUN_OPTIONS'];

export interface EgressRoute {
  /** The environment for the sandboxed command. */
  readonly env: NodeJS.ProcessEnv;
  /** A command line to run inside the sandbox in front of the user's. */
  readonly inner: readonly string[];
  readonly notes: readonly string[];
  attempts(): EgressAttempt[];
  close(): Promise<void>;
}

export type EgressStart =
  | { readonly ok: true; readonly route: EgressRoute }
  | { readonly ok: false; readonly reason: string };

export interface EgressRequest {
  readonly rules: EgressRules;
  /** The environment the monitored command would have run with. */
  readonly env: NodeJS.ProcessEnv;
  readonly platform: SandboxPlatform;
  /** The runtime to run the bridge with, and the bridge itself (Linux). */
  readonly execPath: string;
  readonly bridgePath: string;
  readonly resolve?: Resolve;
}

/** `--use-env-proxy` would have Node go to the proxy behind dephawk's back. */
function withoutEnvProxyFlag(options: string | undefined): string | undefined {
  if (options === undefined) {
    return undefined;
  }
  return options.replace(/(^|\s+)--use-env-proxy(?=\s|$)/g, '').trim();
}

export async function startEgress(request: EgressRequest): Promise<EgressStart> {
  const upstream = upstreamFrom(request.env);
  if (upstream.kind === 'unsupported') {
    return {
      ok: false,
      reason:
        `--sandbox: this machine reaches the internet through a proxy dephawk cannot go through (${upstream.scheme}). ` +
        'Only an http:// proxy is supported; --sandbox-keep network leaves the network as it is.',
    };
  }

  const notes: string[] = [];
  if (upstream.kind === 'http') {
    notes.push(
      `going out through your proxy at ${formatAuthority(upstream.host, upstream.port)}`,
    );
  }

  const env: NodeJS.ProcessEnv = { ...request.env };
  for (const name of [...WITHDRAWN_VARIABLES, ...PROXY_VARIABLES]) {
    delete env[name];
  }
  const nodeOptions = withoutEnvProxyFlag(env['NODE_OPTIONS']);
  if (nodeOptions !== undefined) {
    env['NODE_OPTIONS'] = nodeOptions;
  }
  env[EGRESS_HOSTS_VARIABLE] = egressHostList(request.rules);

  if (request.platform === 'darwin') {
    let proxy;
    try {
      proxy = await startEgressProxy({
        rules: request.rules,
        listen: { port: 0 },
        upstream,
        ...(request.resolve === undefined ? {} : { resolve: request.resolve }),
      });
    } catch (error) {
      return {
        ok: false,
        reason: `--sandbox: the egress proxy did not start (${reason(error)})`,
      };
    }
    Object.assign(env, proxyVariables(proxy.endpoint), {
      [EGRESS_VARIABLE]: proxy.endpoint,
    });
    return {
      ok: true,
      route: {
        env,
        inner: [],
        notes,
        attempts: () => proxy.attempts(),
        close: () => proxy.close(),
      },
    };
  }

  if (!existsSync(request.bridgePath)) {
    return {
      ok: false,
      reason: `--sandbox: ${request.bridgePath} is missing from this install of dephawk`,
    };
  }
  let directory: string;
  let proxy;
  try {
    directory = mkdtempSync(join(tmpdir(), 'dephawk-egress-'));
    proxy = await startEgressProxy({
      rules: request.rules,
      listen: { path: join(directory, 'proxy.sock') },
      upstream,
      ...(request.resolve === undefined ? {} : { resolve: request.resolve }),
    });
  } catch (error) {
    return {
      ok: false,
      reason: `--sandbox: the egress proxy did not start (${reason(error)})`,
    };
  }
  // The bridge is dephawk's own: it is not watched, and not restricted by
  // `--harden`. What would do either is held for the command it runs.
  const held: Record<string, string> = {};
  for (const name of HELD_FROM_BRIDGE) {
    const value = env[name];
    if (value !== undefined) {
      held[name] = value;
      delete env[name];
    }
  }
  env[BRIDGE_HELD] = JSON.stringify(held);
  const socket = proxy.endpoint;
  return {
    ok: true,
    route: {
      env,
      inner: [request.execPath, request.bridgePath, socket, '--'],
      notes,
      attempts: () => proxy.attempts(),
      close: async () => {
        await proxy.close();
        try {
          rmSync(directory, { recursive: true, force: true });
        } catch {
          /* a temporary directory */
        }
      },
    },
  };
}

function reason(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function readIfThere(path: string): string | null {
  try {
    return existsSync(path) ? readFileSync(path, 'utf8') : null;
  } catch {
    return null;
  }
}

/**
 * The hosts an install here downloads from: the public registries, the one
 * configured in `.npmrc` / `.yarnrc.yml` or the environment, and the hosts the
 * lockfile names. Only host names are taken from those files.
 */
export function installRegistries(
  cwd: string,
  env: NodeJS.ProcessEnv,
  locked: readonly LockedPackage[],
  options: { readonly loopback?: boolean } = {},
): string[] {
  const home = env['HOME'] ?? homedir();
  const configs = [
    join(cwd, '.npmrc'),
    join(home, '.npmrc'),
    join(cwd, '.yarnrc.yml'),
    join(home, '.yarnrc.yml'),
  ]
    .map(readIfThere)
    .filter((text): text is string => text !== null);
  return registryHosts({
    env,
    configs,
    resolved: locked.map((entry) => entry.host),
    ...(options.loopback === true ? { loopback: true } : {}),
  });
}

/** What the proxy let through and what it turned away, for the end of a run. */
export function egressSummary(attempts: readonly EgressAttempt[]): string {
  if (attempts.length === 0) {
    return '';
  }
  const reached = new Map<string, number>();
  const refused: EgressAttempt[] = [];
  const unreachable: EgressAttempt[] = [];
  for (const attempt of attempts) {
    if (!attempt.allowed) {
      refused.push(attempt);
    } else if (attempt.reason !== undefined) {
      unreachable.push(attempt);
    } else {
      reached.set(attempt.host, (reached.get(attempt.host) ?? 0) + attempt.count);
    }
  }
  const times = (count: number): string => (count === 1 ? '' : ` ×${String(count)}`);
  const lines: string[] = [];
  if (reached.size > 0) {
    const names = [...reached.entries()].map(([host, count]) => `${host}${times(count)}`);
    lines.push(
      `dephawk: sandbox network — reached ${names.slice(0, 8).join(', ')}${names.length > 8 ? `, +${String(names.length - 8)}` : ''}`,
    );
  }
  for (const attempt of refused.slice(0, 12)) {
    lines.push(
      `dephawk: sandbox network — REFUSED ${formatAuthority(attempt.host, attempt.port)}${times(attempt.count)}: ${attempt.reason ?? 'not allowed'}`,
    );
  }
  if (refused.length > 12) {
    lines.push(
      `dephawk: sandbox network — and ${String(refused.length - 12)} more refused`,
    );
  }
  for (const attempt of unreachable.slice(0, 6)) {
    lines.push(`dephawk: sandbox network — ${attempt.reason ?? ''}`);
  }
  if (refused.length > 0) {
    lines.push(
      '           a refused host is reached by granting it: net.connect in the policy, or --sandbox-connect <host>',
    );
  }
  return `${lines.join('\n')}\n`;
}
