import {
  EGRESS_HOSTS_VARIABLE,
  EGRESS_VARIABLE,
  formatAuthority,
  isLoopbackHost,
  parseAuthority,
  PROXY_VARIABLES,
  proxyVariables,
} from '../../domain/egress.js';
import { hostMatchesAny } from '../../domain/host.js';

/**
 * The way to the egress proxy, from inside a JavaScript runtime.
 *
 * Under `dephawk run --sandbox` with hosts granted, the kernel lets nothing
 * leave the machine and a proxy outside the sandbox reaches the granted hosts
 * (see `adapters/sandbox/egress-proxy.ts`). A program has to *go* to that
 * proxy. Programs dephawk is not inside are pointed at it by `HTTPS_PROXY`
 * and friends. A program dephawk is inside is taken there by dephawk: every
 * TCP connection it opens to somewhere that is not this machine is opened to
 * the proxy instead, with one line in front saying where it was going.
 *
 * Done here rather than left to the proxy variables for two reasons. Most of
 * what a Node program connects with does not read them — `net`, `tls`, a
 * database driver, `fetch` before Node 24. And a library that *does* read them
 * would connect to the proxy by its own hand, and all dephawk would see is a
 * connection to `127.0.0.1`: the package would lose the host it was granted.
 * So on Node the variables are taken out of the process's own environment and
 * handed only to the programs it starts.
 *
 * None of this is what keeps a connection in: the kernel and the proxy do
 * that. A package that goes around this file reaches nothing but loopback.
 */

interface TunnelState {
  readonly host: string;
  readonly port: number;
  /** Host patterns, to refuse by name before a connection is even made. */
  readonly hosts: readonly string[];
  /** What a child process is given that this process does not keep. */
  readonly childVariables: Readonly<Record<string, string>>;
}

let state: TunnelState | null = null;

function isNode(): boolean {
  const globals = globalThis as { Bun?: unknown; Deno?: unknown };
  return globals.Bun === undefined && globals.Deno === undefined;
}

/**
 * Read where the proxy is from the environment the process was started with.
 * Called once, from `register`, before anything else has run.
 */
export function configureEgressTunnel(env: NodeJS.ProcessEnv): void {
  state = null;
  const endpoint = env[EGRESS_VARIABLE];
  if (endpoint === undefined || endpoint.length === 0) {
    return;
  }
  const authority = parseAuthority(endpoint);
  // Only ever a port on this machine: a variable must not be able to send a
  // program's traffic to somebody else's.
  if (authority === null || !isLoopbackHost(authority.host)) {
    return;
  }
  const hosts = (env[EGRESS_HOSTS_VARIABLE] ?? '')
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);

  // A child is told where the proxy is whatever environment it is given. Only
  // on Node are the variables also taken out of this process's own: Bun's and
  // Deno's `fetch` connect below anything dephawk can redirect, and read them.
  const childVariables = proxyVariables(endpoint);
  if (isNode()) {
    for (const name of PROXY_VARIABLES) {
      if (env[name] === childVariables[name]) {
        delete env[name];
      }
    }
  }
  state = { host: authority.host, port: authority.port, hosts, childVariables };
}

export function resetEgressTunnel(): void {
  state = null;
}

/** Where connections are sent instead, or `null` when there is no proxy. */
export function egressEndpoint(): { host: string; port: number } | null {
  return state === null ? null : { host: state.host, port: state.port };
}

/** True when a connection to `host` has to go through the proxy to arrive. */
export function goesThroughProxy(host: string): boolean {
  return state !== null && !isLoopbackHost(host);
}

/**
 * The error for a host the run may not reach — the one the kernel would give
 * for a connection it refused, with the reason and the way to allow it.
 */
export function egressRefusal(host: string, port: number): Error | null {
  if (state === null || hostMatchesAny(host, state.hosts)) {
    return null;
  }
  const authority = formatAuthority(host, port);
  const error = new Error(
    `connect EPERM ${authority} — dephawk sandbox: ${host} is not among the hosts this run may reach ` +
      `(grant it with net.connect in the policy, or --sandbox-connect ${host})`,
  ) as Error & { code: string; syscall: string; address: string; port: number };
  error.code = 'EPERM';
  error.syscall = 'connect';
  error.address = host;
  error.port = port;
  return error;
}

/**
 * Run `spawn` with the proxy variables in the environment a child inherits.
 * They are put back only for as long as the runtime takes to copy it.
 */
export function withEgressVariables<T>(spawn: () => T): T {
  const variables = state?.childVariables ?? null;
  if (variables === null) {
    return spawn();
  }
  const env = process.env;
  const put: string[] = [];
  for (const [name, value] of Object.entries(variables)) {
    if (env[name] === undefined) {
      env[name] = value;
      put.push(name);
    }
  }
  try {
    return spawn();
  } finally {
    for (const name of put) {
      delete env[name];
    }
  }
}

/**
 * The same, for a child whose environment was written out: `env` with the
 * proxy variables in it, or `env` itself when there is nothing to add.
 */
export function pointedAtProxy(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const variables = state?.childVariables ?? null;
  if (variables === null) {
    return env;
  }
  const missing = Object.entries(variables).filter(
    ([name, value]) => env[name] !== value,
  );
  if (missing.length === 0) {
    return env;
  }
  return { ...env, ...Object.fromEntries(missing) };
}
