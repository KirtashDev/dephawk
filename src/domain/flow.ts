/**
 * A secret seen leaving the process: which one, and where to.
 *
 * This is the detail of a `data.egress` event, and its vocabulary. A flow is
 * recorded only when {@link import('./fingerprint.js').FingerprintIndex} found
 * the secret's bytes in outbound data, so unlike every other finding about
 * exfiltration it is an observation, not an inference.
 *
 * The source is a *name* — `env:NPM_TOKEN`, `file:/home/ci/.npmrc` — and never
 * a value. The destination is where the bytes were written: a `host:port`, a
 * local socket path, `dns://name` for a lookup that carried it in the hostname,
 * or one of the {@link LOCAL_DESTINATIONS}.
 *
 * Pure string handling; no Node.
 */
import { extractHost, hostMatchesAny } from './host.js';
import { pathMatches } from './path-glob.js';

/** Between source and destination in a flow's detail. */
const ARROW = ' → ';

/** Sources are named `kind:name`. */
export type SourceKind = 'env' | 'file';

/**
 * Destinations that are not a network peer: the process's own output streams,
 * and an anonymous pipe (a child process's stdin). Nothing leaves the machine
 * through these directly — but a CI log is published, and a pipe into `curl`
 * is a network connection one process removed — so they are reported, and
 * refused only when policy says where the secret may go.
 */
export const LOCAL_DESTINATIONS = ['stdout', 'stderr', 'pipe'] as const;

export interface Flow {
  /** `env:NAME` or `file:/path`. */
  readonly source: string;
  readonly destination: string;
}

export function envSource(name: string): string {
  return `env:${name}`;
}

export function fileSource(path: string): string {
  return `file:${path}`;
}

/** A DNS lookup whose hostname carried the secret. */
export function dnsDestination(hostname: string): string {
  return `dns://${hostname}`;
}

export function formatFlow(source: string, destination: string): string {
  return `${source}${ARROW}${destination}`;
}

/** The two halves of a `data.egress` detail, or null when it is not one. */
export function parseFlow(detail: string): Flow | null {
  const at = detail.indexOf(ARROW);
  if (at <= 0) {
    return null;
  }
  const source = detail.slice(0, at);
  const destination = detail.slice(at + ARROW.length);
  return destination.length === 0 ? null : { source, destination };
}

/** `env:NPM_TOKEN` → `{ kind: 'env', name: 'NPM_TOKEN' }`. */
export function parseSource(
  source: string,
): { readonly kind: SourceKind; readonly name: string } | null {
  if (source.startsWith('env:')) {
    return { kind: 'env', name: source.slice(4) };
  }
  if (source.startsWith('file:')) {
    return { kind: 'file', name: source.slice(5) };
  }
  return null;
}

export function isLocalDestination(destination: string): boolean {
  return (LOCAL_DESTINATIONS as readonly string[]).includes(destination);
}

/**
 * Whether a `flows` key covers a source. `*` covers everything, `env:*` and
 * `file:*` a whole kind, a `file:` key is a path pattern like the ones in
 * `fs.read`, and anything else must be the source exactly.
 */
export function sourceMatches(source: string, pattern: string): boolean {
  if (pattern === '*' || pattern === source) {
    return true;
  }
  const parsed = parseSource(source);
  const wanted = parseSource(pattern);
  if (parsed === null || wanted === null || parsed.kind !== wanted.kind) {
    return false;
  }
  if (wanted.name === '*') {
    return true;
  }
  return parsed.kind === 'file' && pathMatches(parsed.name, wanted.name);
}

/**
 * Whether a destination is on a `flows` list: a local destination by name, a
 * network one by the same host patterns `net.connect` takes.
 */
export function destinationMatchesAny(
  destination: string,
  patterns: readonly string[],
): boolean {
  if (isLocalDestination(destination)) {
    return patterns.includes(destination);
  }
  return hostMatchesAny(
    extractHost(destination),
    patterns.filter((pattern) => !isLocalDestination(pattern)),
  );
}
