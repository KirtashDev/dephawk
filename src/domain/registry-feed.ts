import { lifecycleOf } from './detonation.js';

/**
 * The npm registry's own account of what changed: a sequence of package names,
 * each with a number that only goes up. Reading it is how a version published
 * a minute ago is found without being told its name.
 *
 * Everything here is text from the network, about packages anyone may
 * publish. Nothing is taken from it that is not checked to be the shape
 * expected — a name above all, since the next thing done with it is a URL.
 */
export interface RegistryChange {
  readonly seq: number;
  readonly name: string;
  readonly deleted: boolean;
}

export interface ChangeBatch {
  readonly changes: readonly RegistryChange[];
  /** The highest sequence number seen: where the next read starts. */
  readonly lastSeq: number | null;
}

/** The registry could not be read, or answered in a shape not expected. */
export class RegistryFeedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RegistryFeedError';
  }
}

const NAME_PART = '[a-z0-9][a-z0-9._-]*';
const PACKAGE_NAME = new RegExp(`^(?:@${NAME_PART}/)?${NAME_PART}$`);

/**
 * A name the registry would accept today: lowercase, URL-safe, at most 214
 * characters, an optional scope. Older names with capitals exist and are
 * passed over — nobody can publish a new version under one that a detonation
 * would be the first to see.
 */
export function isPackageName(name: unknown): name is string {
  return (
    typeof name === 'string' &&
    name.length > 0 &&
    name.length <= 214 &&
    PACKAGE_NAME.test(name)
  );
}

/** `@scope/name` as one path segment of a registry URL. */
export function packumentPath(name: string): string {
  return name.replace('/', '%2F');
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** A `_changes` answer: the rows understood, design documents left out. */
export function parseChanges(body: unknown): ChangeBatch {
  if (!isObject(body) || !Array.isArray(body['results'])) {
    throw new RegistryFeedError(
      'the registry answered its changes in a shape this version does not know',
    );
  }
  const changes: RegistryChange[] = [];
  let lastSeq: number | null = null;
  for (const row of body['results']) {
    if (!isObject(row)) {
      continue;
    }
    const seq = row['seq'];
    if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq < 0) {
      continue;
    }
    lastSeq = lastSeq === null ? seq : Math.max(lastSeq, seq);
    if (isPackageName(row['id'])) {
      changes.push({ seq, name: row['id'], deleted: row['deleted'] === true });
    }
  }
  return { changes, lastSeq };
}

/** The sequence number the registry is at. */
export function parseHead(body: unknown): number {
  const seq = isObject(body) ? body['update_seq'] : undefined;
  if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq < 0) {
    throw new RegistryFeedError('the registry did not say what sequence number it is at');
  }
  return seq;
}

/** A version published a short while ago. */
export interface FreshVersion {
  readonly name: string;
  readonly version: string;
  /** ISO time the registry gives for the publish. */
  readonly published: string;
  /** The package's first version: there is no history to compare it with. */
  readonly firstRelease: boolean;
  /** Its install hooks, as the registry holds them. */
  readonly lifecycle: Readonly<Record<string, string>>;
}

const VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
/** A publish time this far ahead of our clock is a clock, not a forgery. */
const SKEW_MS = 5 * 60_000;

/**
 * The newest version in a packument, when it was published within `windowMs`
 * of `now`. Newest by publish time, not by `latest`: a version put out under
 * another tag is installed by whoever asks for it by number.
 *
 * `null` when there is none — the change was a deprecation, a tag moved, or
 * an unpublish — or when the document is not one that can be trusted to say.
 */
export function freshVersion(
  packument: unknown,
  now: number,
  windowMs: number,
): FreshVersion | null {
  if (!isObject(packument) || !isPackageName(packument['name'])) {
    return null;
  }
  const time = packument['time'];
  const versions = packument['versions'];
  if (!isObject(time) || !isObject(versions)) {
    return null;
  }
  let newest: { version: string; at: number } | null = null;
  let count = 0;
  for (const [version, stamp] of Object.entries(time)) {
    if (!VERSION.test(version) || typeof stamp !== 'string') {
      continue;
    }
    const at = Date.parse(stamp);
    if (Number.isNaN(at)) {
      continue;
    }
    count += 1;
    if (newest === null || at > newest.at) {
      newest = { version, at };
    }
  }
  if (newest === null || newest.at > now + SKEW_MS || now - newest.at > windowMs) {
    return null;
  }
  const manifest = versions[newest.version];
  if (!isObject(manifest)) {
    // In `time` and not in `versions`: published, and taken down since.
    return null;
  }
  return {
    name: packument['name'],
    version: newest.version,
    published: new Date(newest.at).toISOString(),
    firstRelease: count === 1,
    lifecycle: lifecycleOf(manifest['scripts']),
  };
}
