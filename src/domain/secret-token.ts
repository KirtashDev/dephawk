/**
 * Which substrings of a secret are worth recognising again later.
 *
 * {@link import('./fingerprint.js').FingerprintIndex} can spot a registered
 * string inside outbound data. What to register is the hard part, because a
 * "secret file" is mostly not secret: `.npmrc` is a registry URL and one token,
 * `.env` is `NODE_ENV=production` and one password, a private key opens with a
 * header that is identical in every key ever generated. Fingerprint all of it
 * and every request to `registry.npmjs.org` reads as a leak of `.npmrc`.
 *
 * So only the parts that look machine-generated are kept — long, mixed-class,
 * high-variety runs — and the parts every secret of a kind shares are cut off:
 * the `ghp_` / `npm_` prefixes, a JWT's header and claims, the structural
 * opening lines of a PEM block.
 *
 * Pure string transforms; no Node. A heuristic, stated as one: it decides what
 * dephawk can *prove* left the process, not what is sensitive.
 */

/** The shortest token worth registering — one fingerprint window. */
export const MIN_TOKEN_LENGTH = 12;

/** A run this long is considered at all (shorter ones are words and ids). */
const MIN_CANDIDATE_LENGTH = 16;

/** How many tokens one file may contribute, longest first. */
const MAX_TOKENS_PER_SOURCE = 64;

/** How much of a file is examined. A secret file is small; a large one is not one. */
const MAX_SOURCE_LENGTH = 256 * 1024;

/**
 * Prefixes that announce the *kind* of token and are the same in every one.
 * Kept out of the fingerprint: `github_pat_` followed by one more character is
 * already a twelve-character window that would match any other GitHub token —
 * or the word in a log line.
 */
const KNOWN_PREFIXES: readonly RegExp[] = [
  /^github_pat_/,
  /^gh[pousr]_/,
  /^npm_/,
  /^glpat-/,
  /^xox[baprs]-/,
  /^sk-(?:ant-|proj-|live-|test-)?/,
  /^A[KS]IA/,
  /^pypi-/,
  /^dop_v1_/,
  /^shpat_/,
];

/** A JWT; only its signature (the last group) is unique to the token. */
const JWT = /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.([A-Za-z0-9_-]{16,})/g;

/** A run of the characters machine-generated secrets are made of. */
const CANDIDATE = /[A-Za-z0-9+/_-]{16,}/g;

/** `-----BEGIN … -----` through `-----END … -----`, body captured. */
const PEM_BLOCK = /-----BEGIN [^-\n]+-----\r?\n([\s\S]*?)-----END [^-\n]+-----/g;

/** `scheme://user:password@host` — the password is the secret, not the URL. */
const URL_PASSWORD = /^[a-z][a-z0-9+.-]*:\/\/[^:@/\s]*:([^@\s]+)@/i;

/** Strip a kind-announcing prefix, if the token has one. */
export function stripKnownPrefix(token: string): string {
  for (const prefix of KNOWN_PREFIXES) {
    const match = prefix.exec(token);
    if (match !== null) {
      return token.slice(match[0].length);
    }
  }
  return token;
}

function distinctChars(text: string): number {
  return new Set(text).size;
}

/**
 * A `/`-separated run made of words — `Users/alice/Library/Preferences` — is a
 * path, not a key. Base64 has slashes too, but its segments are not words.
 */
function looksLikePath(token: string): boolean {
  const segments = token.split('/');
  if (segments.length < 3) {
    return false;
  }
  const words = segments.filter((segment) => /^[A-Za-z._-]{3,}$/.test(segment));
  return words.length >= 2;
}

/**
 * Whether a run of token characters looks machine-generated rather than
 * written: several character classes, and too much variety for an identifier.
 */
export function looksRandom(token: string): boolean {
  const length = token.length;
  if (length < MIN_CANDIDATE_LENGTH) {
    return false;
  }
  const hasDigit = /[0-9]/.test(token);
  const classes =
    Number(/[a-z]/.test(token)) + Number(/[A-Z]/.test(token)) + Number(hasDigit);
  if (classes < 2) {
    return false; // `aws_secret_access_key`, `registry`, an all-caps constant
  }
  if (!hasDigit && length < 32) {
    return false; // `ApplicationCache`, `sslCertificateAuthority` — camelCase names
  }
  if (looksLikePath(token)) {
    return false;
  }
  const distinct = distinctChars(token);
  if (/^[0-9a-fA-F-]+$/.test(token)) {
    // Hex has sixteen symbols to choose from, so variety tops out early.
    return length >= 32 && distinct >= 10;
  }
  return distinct >= Math.min(Math.ceil(length / 2), 12);
}

/** Longest first, capped, and each one cut down to its unique part. */
function finish(found: readonly string[]): string[] {
  const unique = new Set<string>();
  for (const token of found) {
    const core = stripKnownPrefix(token);
    if (core.length >= MIN_TOKEN_LENGTH) {
      unique.add(core);
    }
  }
  return [...unique].sort((a, b) => b.length - a.length).slice(0, MAX_TOKENS_PER_SOURCE);
}

/**
 * Drop the opening lines of each PEM body. They encode the container — the
 * ASN.1 header of an RSA key, `openssh-key-v1` and the cipher names of an
 * OpenSSH one — and are byte-identical across every key of that type.
 */
function withoutPemPreamble(text: string): string {
  return text.replace(PEM_BLOCK, (_block, body: string) => {
    const lines = body.split(/\r?\n/).filter((line) => line.length > 0);
    return lines.length > 4 ? lines.slice(2).join('\n') : '';
  });
}

/**
 * The high-entropy tokens inside a file's text — what to recognise if it turns
 * up in outbound data. Empty for a file with nothing machine-generated in it.
 */
export function extractSecretTokens(text: string): string[] {
  let remaining =
    text.length > MAX_SOURCE_LENGTH ? text.slice(0, MAX_SOURCE_LENGTH) : text;
  const found: string[] = [];

  remaining = remaining.replace(JWT, (_jwt, signature: string) => {
    found.push(signature);
    return ' ';
  });
  remaining = withoutPemPreamble(remaining);

  for (const match of remaining.matchAll(CANDIDATE)) {
    if (looksRandom(match[0])) {
      found.push(match[0]);
    }
  }
  return finish(found);
}

/**
 * What to recognise from an environment variable already known to be secret —
 * by its name, or because its value carries a credential.
 *
 * More lenient than {@link extractSecretTokens}: the variable has been singled
 * out, so a value that is merely long and varied is taken whole. A connection
 * string contributes only its password, because the rest of it (the host, the
 * database name) is in every packet the driver sends.
 */
export function envSecretTokens(value: string): string[] {
  const password = URL_PASSWORD.exec(value)?.[1];
  if (password !== undefined) {
    const candidates = [password];
    try {
      const decoded = decodeURIComponent(password);
      if (decoded !== password) {
        candidates.push(decoded);
      }
    } catch {
      /* not percent-encoded — the literal form is all there is */
    }
    return finish(candidates);
  }

  const extracted = extractSecretTokens(value);
  if (extracted.length > 0) {
    return extracted;
  }
  if (
    value.length >= MIN_TOKEN_LENGTH &&
    value.length <= 512 &&
    !/\s/.test(value) &&
    distinctChars(value) >= 6
  ) {
    return finish([value]);
  }
  return [];
}
