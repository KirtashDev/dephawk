import { extractHost } from './host.js';

/** Who and where this process is, as an attacker's probe would report it. */
export interface HostIdentity {
  /** The operating-system user name. */
  readonly user: string;
  /** The machine's hostname, with or without its domain. */
  readonly host: string;
}

/** Shorter than this, a name turns up in other words' company by chance. */
const MIN_USER = 2;
const MIN_HOST = 3;

/**
 * True when the name in a lookup or connection carries both this machine's
 * hostname and its user name, below the domain it is asked of.
 *
 * That is the out-of-band beacon: whoever runs the domain's name server reads
 * the question, so nothing needs to connect. It is what most
 * dependency-confusion probes do on install or import.
 *
 * **Both** are required, in two different places. One alone is ordinary — a
 * machine looks itself up, a person has a domain with their name — and the
 * pair has no innocent reading: no service is addressed by who is asking and
 * from where. A probe that sends only one of them is therefore not named; its
 * lookup is still a row in the report. The registered domain itself (the last
 * two labels) is not looked at, since it cannot be payload.
 *
 * Plain and hex spellings are read. Anything else — base32, encryption — is
 * not, and {@link import('./threat.js').detectDnsTunnels} only sees it when
 * there is a stream of it.
 */
export function namesThisHost(detail: string, identity: HostIdentity): boolean {
  const user = words(identity.user);
  const host = words(identity.host.split('.')[0] ?? '');
  if (user.length < MIN_USER || host.length < MIN_HOST || host === 'localhost') {
    return false;
  }
  const payload = extractHost(detail).replace(/\.$/, '').split('.').slice(0, -2);
  if (payload.length === 0) {
    return false;
  }
  // The longer first, so that a user called `jane` on `jane-laptop` is not
  // found inside the hostname.
  const [first, second] = host.length >= user.length ? [host, user] : [user, host];
  const text = `-${words(payload.map(fromHex).join('.'))}-`;
  const at = text.indexOf(`-${first}-`);
  if (at === -1) {
    return false;
  }
  // Cut the first one out and keep the separators on both sides of it.
  const rest = `${text.slice(0, at + 1)}${text.slice(at + first.length + 1)}`;
  return rest.includes(`-${second}-`);
}

/**
 * Lower case, with every run of anything else as one hyphen: probes join the
 * parts with whatever they like, and replace what a DNS label cannot hold.
 */
function words(text: string): string {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '');
}

/** A label that is nothing but hex pairs, read; any other label as it is. */
function fromHex(label: string): string {
  if (!/^(?:[0-9a-f]{2}){2,}$/i.test(label)) {
    return label;
  }
  const text = (label.match(/../g) ?? [])
    .map((pair) => String.fromCharCode(parseInt(pair, 16)))
    .join('');
  // A name that merely looks like hex (`cafe`, a CDN hash) decodes to noise.
  return /^[\x20-\x7e]+$/.test(text) ? text : label;
}
