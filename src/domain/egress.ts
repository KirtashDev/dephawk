import { extractHost, hostMatchesAny } from './host.js';
import { isInternalTarget } from './threat.js';

/**
 * Which hosts a sandboxed run may reach — the rule the egress proxy applies.
 *
 * Under `--sandbox` the kernel refuses every connection that leaves the
 * machine. When the policy grants connections, one door is left: a proxy that
 * dephawk runs *outside* the sandbox, on loopback, which connects onward only
 * to the hosts listed here. So the list is enforced for the whole process
 * tree — a native addon, a `curl` in a postinstall script, your own code —
 * and not only for the JavaScript dephawk is inside.
 *
 * The proxy is asked for a host by name and resolves it itself, so the
 * decision is made on the name the policy talks about, and the address it
 * connects to is the one it just checked.
 */
export interface EgressRules {
  /** Host patterns, as `net.connect` takes them: `api.example.com`, `*.example.com`, an IP. */
  readonly hosts: readonly string[];
  /** `name → address`: reach this host at this address, without resolving it. */
  readonly pins: Readonly<Record<string, string>>;
}

export const NO_EGRESS: EgressRules = { hosts: [], pins: {} };

export interface Authority {
  readonly host: string;
  readonly port: number;
}

const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6 = /^[0-9a-f:]*:[0-9a-f:.]*$/;
const NAME = /^[a-z0-9_](?:[a-z0-9._-]{0,251}[a-z0-9_])?$/;

export function isIpLiteral(host: string): boolean {
  return IPV4.test(host) || (host.includes(':') && IPV6.test(host));
}

/**
 * A host as the rules compare it: lower case, no brackets, no trailing dot.
 * `null` for anything that is not a host name or an IP literal — a host with a
 * space, a slash, a control character or a zone id is refused, not guessed at.
 */
export function cleanHost(text: string): string | null {
  let host = text.trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }
  if (host.endsWith('.') && !host.includes(':')) {
    host = host.slice(0, -1);
  }
  if (host.length === 0 || host.length > 253) {
    return null;
  }
  return isIpLiteral(host) || NAME.test(host) ? host : null;
}

function toPort(text: string): number | null {
  if (!/^\d{1,5}$/.test(text)) {
    return null;
  }
  const port = Number(text);
  return port >= 1 && port <= 65535 ? port : null;
}

/** `host:port` or `[v6]:port`, as a CONNECT request line carries it. */
export function parseAuthority(text: string, defaultPort?: number): Authority | null {
  const value = text.trim();
  let hostText: string;
  let portText: string | null;
  if (value.startsWith('[')) {
    const close = value.indexOf(']');
    if (close === -1) {
      return null;
    }
    hostText = value.slice(0, close + 1);
    const rest = value.slice(close + 1);
    if (rest.length > 0 && !rest.startsWith(':')) {
      return null;
    }
    portText = rest.length > 0 ? rest.slice(1) : null;
  } else {
    const colon = value.lastIndexOf(':');
    // A bare IPv6 literal has no port to tell apart from its last group.
    if (colon === -1 || value.indexOf(':') !== colon) {
      hostText = value;
      portText = null;
    } else {
      hostText = value.slice(0, colon);
      portText = value.slice(colon + 1);
    }
  }
  const host = cleanHost(hostText);
  const port = portText === null ? (defaultPort ?? null) : toPort(portText);
  return host === null || port === null ? null : { host, port };
}

export function formatAuthority(host: string, port: number): string {
  return host.includes(':') ? `[${host}]:${String(port)}` : `${host}:${String(port)}`;
}

const LOOPBACK_NAMES: ReadonlySet<string> = new Set([
  'localhost',
  'ip6-localhost',
  'ip6-loopback',
]);

/**
 * True for a host that is this machine by its own name: what the sandbox
 * leaves reachable directly, and so what is never sent through the proxy.
 */
export function isLoopbackHost(text: string): boolean {
  const host = cleanHost(text);
  if (host === null) {
    return false;
  }
  if (LOOPBACK_NAMES.has(host) || host.endsWith('.localhost')) {
    return true;
  }
  if (host === '::1' || host === '::' || host === '0.0.0.0') {
    return true;
  }
  if (IPV4.test(host)) {
    return host.startsWith('127.');
  }
  return /^::ffff:127\.(?:\d{1,3}\.){2}\d{1,3}$/.test(host);
}

export type HostVerdict =
  | { readonly allowed: true; readonly pin?: string }
  | { readonly allowed: false; readonly reason: string };

/** May this run ask for `host` at all? */
export function judgeHost(host: string, rules: EgressRules): HostVerdict {
  const pin = Object.hasOwn(rules.pins, host) ? rules.pins[host] : undefined;
  if (pin !== undefined) {
    return { allowed: true, pin };
  }
  if (hostMatchesAny(host, rules.hosts)) {
    return { allowed: true };
  }
  return {
    allowed: false,
    reason: `${host} is not among the hosts this run may reach`,
  };
}

/**
 * …and once it is resolved, may it be reached where it resolved to?
 *
 * A granted *public* name that resolves inside the network — loopback, a
 * private range, the cloud metadata address — is how a connection is steered
 * to a service it was never meant to reach. The proxy sits outside the
 * sandbox, so it must not become the way in. Such an address is reached only
 * when it is itself listed, or the host is pinned to it.
 */
export function judgeAddresses(
  host: string,
  addresses: readonly string[],
  rules: EgressRules,
): HostVerdict {
  if (addresses.length === 0) {
    return { allowed: false, reason: `${host} did not resolve` };
  }
  for (const address of addresses) {
    if (isInternalTarget(address) && !hostMatchesAny(address, rules.hosts)) {
      return {
        allowed: false,
        reason:
          host === address
            ? `${host} is inside the network`
            : `${host} resolves to ${address}, inside the network (--sandbox-connect ${host}=${address} reaches it there)`,
      };
    }
  }
  return { allowed: true };
}

export interface ConnectList {
  readonly hosts: string[];
  readonly pins: Record<string, string>;
  /** Entries that are neither a host pattern nor `host=address`. */
  readonly bad: string[];
}

/** `--sandbox-connect api.example.com,*.cdn.example,db.internal=10.0.0.5`. */
export function parseConnectList(values: readonly string[]): ConnectList {
  const hosts: string[] = [];
  const pins: Record<string, string> = Object.create(null) as Record<string, string>;
  const bad: string[] = [];
  for (const raw of values) {
    const entry = raw.trim();
    if (entry.length === 0) {
      continue;
    }
    const eq = entry.indexOf('=');
    if (eq !== -1) {
      const name = cleanHost(entry.slice(0, eq));
      const address = cleanHost(entry.slice(eq + 1));
      if (name === null || address === null || !isIpLiteral(address)) {
        bad.push(entry);
      } else {
        pins[name] = address;
      }
      continue;
    }
    const pattern = hostPattern(entry);
    if (pattern === null) {
      bad.push(entry);
    } else {
      hosts.push(pattern);
    }
  }
  return { hosts: [...new Set(hosts)], pins, bad };
}

/** A host pattern as the policy writes one, or `null` when it is not one. */
export function hostPattern(text: string): string | null {
  const value = text.trim().toLowerCase();
  if (value.startsWith('*.')) {
    const suffix = cleanHost(value.slice(2));
    return suffix === null || isIpLiteral(suffix) ? null : `*.${suffix}`;
  }
  return cleanHost(value);
}

const DEFAULT_REGISTRIES: readonly string[] = [
  'registry.npmjs.org',
  'registry.yarnpkg.com',
];

/** Environment variables that name a registry. */
const REGISTRY_VARIABLE =
  /^(?:npm_config_(?:.+:)?registry|yarn_npm_registry_server|bun_config_registry|corepack_npm_registry)$/i;
const NPMRC_REGISTRY = /^\s*(?:@[^:\s=]+:)?registry\s*=\s*["']?([^"'\s]+)/;
const YARNRC_REGISTRY = /^\s*npmRegistryServer:\s*["']?([^"'\s]+)/;

export interface RegistrySources {
  readonly env?: Readonly<Record<string, string | undefined>>;
  /** The text of each `.npmrc` / `.yarnrc.yml` that applies. */
  readonly configs?: readonly string[];
  /** Hosts the lockfile says packages come from. */
  readonly resolved?: readonly (string | undefined)[];
  /**
   * Keep a registry that is on this machine (`registry=http://localhost:4873/`,
   * a local Verdaccio). The sandbox's list leaves those out — loopback never
   * goes through its proxy. The list of what the package manager may reach as
   * the package manager needs them: it is its registry like any other.
   */
  readonly loopback?: boolean;
}

/**
 * The hosts an install is expected to download from: the public registries,
 * whichever registry is configured, and wherever the lockfile says a package
 * comes from. Everything else an install reaches for — a binary fetched by a
 * postinstall script, a telemetry endpoint — is not here, which is the point:
 * it is refused and named, and the user decides whether it belongs.
 */
export function registryHosts(sources: RegistrySources): string[] {
  const hosts = new Set<string>(DEFAULT_REGISTRIES);
  const add = (value: string | undefined): void => {
    if (value === undefined || value.length === 0) {
      return;
    }
    const host = cleanHost(extractHost(value));
    if (host === null || (isLoopbackHost(host) && sources.loopback !== true)) {
      return;
    }
    hosts.add(host);
    if (host === 'github.com') {
      // npm fetches a `github:` dependency as a tarball from here.
      hosts.add('codeload.github.com');
    }
  };
  for (const [name, value] of Object.entries(sources.env ?? {})) {
    if (REGISTRY_VARIABLE.test(name)) {
      add(value);
    }
  }
  for (const text of sources.configs ?? []) {
    for (const line of text.split(/\r?\n/)) {
      const match = NPMRC_REGISTRY.exec(line) ?? YARNRC_REGISTRY.exec(line);
      if (match !== null) {
        add(match[1]);
      }
    }
  }
  for (const host of sources.resolved ?? []) {
    add(host);
  }
  return [...hosts];
}

/**
 * The variables that point a program at a proxy. Programs dephawk is not
 * inside — `git`, `curl`, a Python script — find the egress proxy through
 * these; a JavaScript runtime dephawk *is* inside is taken there by dephawk
 * (see `egress-tunnel.ts`), with the package that asked still attached.
 */
export const PROXY_VARIABLES: readonly string[] = [
  'HTTP_PROXY',
  'http_proxy',
  'HTTPS_PROXY',
  'https_proxy',
];

/**
 * Variables that would send a program somewhere other than the egress proxy,
 * or make a runtime use it behind dephawk's back. Withdrawn for the run.
 */
export const WITHDRAWN_VARIABLES: readonly string[] = [
  'ALL_PROXY',
  'all_proxy',
  'FTP_PROXY',
  'ftp_proxy',
  'npm_config_proxy',
  'npm_config_https_proxy',
  'NPM_CONFIG_PROXY',
  'NPM_CONFIG_HTTPS_PROXY',
  'YARN_HTTP_PROXY',
  'YARN_HTTPS_PROXY',
  'NODE_USE_ENV_PROXY',
];

/** The address programs inside the sandbox find the proxy at. */
export const EGRESS_VARIABLE = 'DEPHAWK_EGRESS';
/** The host patterns, so a refusal can be said in-process and by name. */
export const EGRESS_HOSTS_VARIABLE = 'DEPHAWK_EGRESS_HOSTS';

const NO_PROXY = 'localhost,127.0.0.1,::1';

export function proxyVariables(endpoint: string): Record<string, string> {
  const url = `http://${endpoint}`;
  const variables: Record<string, string> = { NO_PROXY, no_proxy: NO_PROXY };
  for (const name of PROXY_VARIABLES) {
    variables[name] = url;
  }
  return variables;
}

/** What `DEPHAWK_EGRESS_HOSTS` carries: every pattern and every pinned name. */
export function egressHostList(rules: EgressRules): string {
  return [...new Set([...rules.hosts, ...Object.keys(rules.pins)])].join(',');
}

/**
 * The header that marks a CONNECT as one dephawk made in-process on behalf of
 * a plain `net`/`tls` connection. The caller is not an HTTP client and is not
 * waiting for `200 Connection Established`, so the proxy answers such a
 * request with the connection itself — or by closing it.
 */
export const TUNNEL_HEADER = 'dephawk-tunnel';

export function tunnelRequest(host: string, port: number): string {
  const authority = formatAuthority(host, port);
  return `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n${TUNNEL_HEADER}: 1\r\n\r\n`;
}

/** A proxy the machine itself needs to reach the internet. */
export type Upstream =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'http';
      readonly host: string;
      readonly port: number;
      /** `user:password`, when the proxy URL carries one. */
      readonly credentials: string | null;
      readonly bypass: readonly string[];
    }
  | { readonly kind: 'unsupported'; readonly scheme: string };

/**
 * The proxy the *user's* environment names, if any: on a network where the
 * internet is reached through one, the egress proxy has to go through it too.
 */
export function upstreamFrom(
  env: Readonly<Record<string, string | undefined>>,
): Upstream {
  const value =
    env['HTTPS_PROXY'] ??
    env['https_proxy'] ??
    env['HTTP_PROXY'] ??
    env['http_proxy'] ??
    env['ALL_PROXY'] ??
    env['all_proxy'];
  if (value === undefined || value.trim().length === 0) {
    return { kind: 'none' };
  }
  const text = value.trim();
  const scheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(text)?.[1]?.toLowerCase() ?? 'http';
  if (scheme !== 'http') {
    return { kind: 'unsupported', scheme };
  }
  let rest = text.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
  const slash = rest.search(/[/?#]/);
  if (slash !== -1) {
    rest = rest.slice(0, slash);
  }
  const at = rest.lastIndexOf('@');
  let credentials: string | null = null;
  if (at !== -1) {
    try {
      credentials = decodeURIComponent(rest.slice(0, at));
    } catch {
      credentials = rest.slice(0, at);
    }
    rest = rest.slice(at + 1);
  }
  const authority = parseAuthority(rest, 80);
  if (authority === null) {
    return { kind: 'unsupported', scheme: 'unreadable' };
  }
  const bypass = (env['NO_PROXY'] ?? env['no_proxy'] ?? '')
    .split(',')
    .map((entry) => entry.trim().toLowerCase())
    .filter((entry) => entry.length > 0);
  return {
    kind: 'http',
    host: authority.host,
    port: authority.port,
    credentials,
    bypass,
  };
}

/** `NO_PROXY`: is this host reached directly, not through the user's proxy? */
export function bypassesUpstream(host: string, bypass: readonly string[]): boolean {
  for (const entry of bypass) {
    if (entry === '*') {
      return true;
    }
    const suffix = entry.replace(/^\*?\./, '').replace(/:\d+$/, '');
    if (suffix.length > 0 && (host === suffix || host.endsWith(`.${suffix}`))) {
      return true;
    }
  }
  return false;
}
