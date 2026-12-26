/**
 * Pure host parsing and prefix-glob matching used by network policy.
 *
 * A pattern is either an exact host (`api.example.com`) or a prefix glob
 * (`*.example.com`). The glob matches the apex and any subdomain:
 * `*.example.com` matches `example.com`, `a.example.com`, `a.b.example.com`.
 * No other glob syntax is supported — this is deliberately small and auditable.
 */

/**
 * A scheme the runtime reads leniently: after it, any run of slashes — forward
 * or back, one or many — leads to the host. `https:/host`, `https:\\\\host` and
 * `https:///host` all connect to `host`.
 */
const LENIENT_SCHEME = /^(?:https?|wss?|ftp):[\\/]+/i;

/** Any other scheme: `udp://host`. At the start, or it is not a scheme. */
const SCHEME = /^[a-z][a-z0-9+.-]*:\/\//i;

/**
 * The authority of a connection detail — `host`, `host:port`, `[v6]:port` —
 * with the scheme, the user name and everything after the host taken off.
 *
 * The detail is text the calling code wrote, and the runtime reads the same
 * text with a parser of its own. Every step here is that parser's, in its
 * order, because a difference is a way through: until 0.18.1 the user name was
 * taken off before the path was cut, so `https://any.host/@allowed.host/` read
 * as `allowed.host` — and a scoped package's tarball,
 * `https://registry.npmjs.org/@scope/name/-/name-1.0.0.tgz`, as `scope`.
 *
 *  1. Tabs and line breaks are dropped wherever they are.
 *  2. A scheme is recognised at the start only (`?next=https://…` is a query).
 *  3. The authority ends at the first `/`, `?`, `#` or `\`.
 *  4. Inside it, the user name ends at the *last* `@`.
 *
 * What only a full URL parser can read — `https:host` with no slash, a
 * percent-encoded or numeric host — is the interceptor's to settle before it
 * gets here; see `asTheRuntimeReads`. Read alone, such a form comes out as
 * itself, which matches no rule.
 */
function authorityOf(detail: string): string {
  let rest = detail.replace(/[\t\n\r]/g, '').trim();

  const scheme = LENIENT_SCHEME.exec(rest) ?? SCHEME.exec(rest);
  if (scheme !== null) {
    rest = rest.slice(scheme[0].length);
  }

  const boundary = rest.search(/[/?#\\]/);
  if (boundary !== -1) {
    rest = rest.slice(0, boundary);
  }

  const atIndex = rest.lastIndexOf('@');
  return atIndex === -1 ? rest : rest.slice(atIndex + 1);
}

/**
 * Extract a bare hostname from an outbound-connection detail string.
 * Accepts full URLs (`https://host:443/path`), `host:port`, and bare hosts.
 * Returns the lowercased hostname, or the trimmed input if nothing parses.
 */
export function extractHost(detail: string): string {
  let rest = authorityOf(detail);

  // IPv6 literal in brackets: keep the inside, ignore any :port after `]`.
  if (rest.startsWith('[')) {
    const close = rest.indexOf(']');
    if (close !== -1) {
      return rest.slice(1, close).toLowerCase();
    }
  }

  // Strip a trailing :port (but not for the bracketless IPv6 case handled above).
  const colonIndex = rest.lastIndexOf(':');
  if (colonIndex !== -1 && !rest.includes(']')) {
    const maybePort = rest.slice(colonIndex + 1);
    if (/^\d+$/.test(maybePort)) {
      rest = rest.slice(0, colonIndex);
    }
  }

  return rest.toLowerCase();
}

/**
 * The explicit port in an outbound-connection detail, or null.
 *
 * Explicit only: a scheme's default port is not inferred, because the one caller
 * asks "is this a well-known *infrastructure* port", and `https://host` with no
 * port is never one. Reads the same authority as {@link extractHost}, so the two
 * agree on where the host ends and the port begins.
 */
export function extractPort(detail: string): number | null {
  let rest = authorityOf(detail);

  // A bracketed IPv6 literal: the port, if any, follows the `]`.
  if (rest.startsWith('[')) {
    const close = rest.indexOf(']');
    if (close === -1) {
      return null;
    }
    rest = rest.slice(close + 1);
    return rest.startsWith(':') ? toPort(rest.slice(1)) : null;
  }

  const colonIndex = rest.lastIndexOf(':');
  // Bare IPv6 (more than one colon) has no port to read without brackets.
  if (colonIndex === -1 || rest.indexOf(':') !== colonIndex) {
    return null;
  }
  return toPort(rest.slice(colonIndex + 1));
}

function toPort(text: string): number | null {
  if (!/^\d{1,5}$/.test(text)) {
    return null;
  }
  const port = Number(text);
  return port >= 1 && port <= 65535 ? port : null;
}

/** True when `host` matches a single allowlist `pattern`. */
export function hostMatches(host: string, pattern: string): boolean {
  const h = host.toLowerCase();
  const p = pattern.toLowerCase();

  if (p.startsWith('*.')) {
    const suffix = p.slice(2); // e.g. "example.com"
    return h === suffix || h.endsWith(`.${suffix}`);
  }
  return h === p;
}

/** True when `host` matches any pattern in `patterns`. */
export function hostMatchesAny(host: string, patterns: readonly string[]): boolean {
  return patterns.some((pattern) => hostMatches(host, pattern));
}
