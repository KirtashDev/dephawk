/**
 * What a lockfile says will be installed: every package, at the exact version.
 *
 * Read so that an install can be checked *before it runs* — see
 * {@link import('../adapters/advisories/osv.js')}. Pure text in, plain data
 * out; nothing here touches the disk or the network.
 */
export interface LockedPackage {
  readonly name: string;
  readonly version: string;
  /**
   * The host the lockfile says the package comes from, when it says. A package
   * from anywhere but the public registry is not public knowledge, and its
   * name is not sent to anyone.
   */
  readonly host?: string;
}

/** The lockfiles understood, by file name. */
export const LOCKFILES: readonly string[] = [
  'npm-shrinkwrap.json',
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lock',
];

/** A lockfile that exists but cannot be read as text. */
export const BINARY_LOCKFILES: readonly string[] = ['bun.lockb'];

const EXACT_VERSION = /^\d+\.\d+\.\d+/;

/** The packages `text`, the contents of the lockfile called `file`, pins. */
export function parseLockfile(file: string, text: string): LockedPackage[] {
  const found = new Map<string, LockedPackage>();
  const add = (name: string, version: string, host?: string): void => {
    if (name.length === 0 || !EXACT_VERSION.test(version)) {
      return; // a git URL, a tarball, a workspace link — nothing a feed knows
    }
    const key = `${name}@${version}`;
    if (!found.has(key)) {
      found.set(key, host === undefined ? { name, version } : { name, version, host });
    }
  };

  if (file === 'package-lock.json' || file === 'npm-shrinkwrap.json') {
    npmLock(text, add);
  } else if (file === 'yarn.lock') {
    yarnLock(text, add);
  } else if (file === 'pnpm-lock.yaml') {
    pnpmLock(text, add);
  } else if (file === 'bun.lock') {
    bunLock(text, add);
  }
  return [...found.values()];
}

type Add = (name: string, version: string, host?: string) => void;

function hostOf(url: unknown): string | undefined {
  if (typeof url !== 'string') {
    return undefined;
  }
  try {
    return new URL(url).host || undefined;
  } catch {
    return undefined;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const NODE_MODULES = 'node_modules/';

function npmLock(text: string, add: Add): void {
  let lock: unknown;
  try {
    lock = JSON.parse(text);
  } catch {
    return;
  }
  if (!isRecord(lock)) {
    return;
  }
  // lockfileVersion 2 and 3: a flat map keyed by where each package is put.
  const packages = lock['packages'];
  if (isRecord(packages)) {
    for (const [path, entry] of Object.entries(packages)) {
      if (!isRecord(entry) || entry['link'] === true) {
        continue;
      }
      const at = path.lastIndexOf(NODE_MODULES);
      if (at === -1) {
        continue; // the project itself, or a workspace folder
      }
      // An alias (`"a": "npm:b@1"`) is installed under one name and *is* another.
      const name =
        typeof entry['name'] === 'string'
          ? entry['name']
          : path.slice(at + NODE_MODULES.length);
      if (typeof entry['version'] === 'string') {
        add(name, entry['version'], hostOf(entry['resolved']));
      }
    }
    return;
  }
  // lockfileVersion 1: a tree.
  const walk = (dependencies: unknown): void => {
    if (!isRecord(dependencies)) {
      return;
    }
    for (const [name, entry] of Object.entries(dependencies)) {
      if (!isRecord(entry)) {
        continue;
      }
      if (typeof entry['version'] === 'string') {
        add(name, entry['version'], hostOf(entry['resolved']));
      }
      walk(entry['dependencies']);
    }
  };
  walk(lock['dependencies']);
}

/** `name` out of `name@range`, where the name may itself start with `@`. */
function nameOfSpec(spec: string): string {
  const at = spec.indexOf('@', 1);
  return at === -1 ? spec : spec.slice(0, at);
}

function unquote(text: string): string {
  const trimmed = text.trim();
  const quoted =
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")));
  return quoted ? trimmed.slice(1, -1) : trimmed;
}

/**
 * Yarn, classic and Berry. Both are blocks: a line of specs at column zero,
 * then indented fields. Classic writes `version "1.2.3"`; Berry writes
 * `version: 1.2.3` and says what the entry really is in `resolution`.
 */
function yarnLock(text: string, add: Add): void {
  let name = '';
  let version = '';
  let host: string | undefined;
  const flush = (): void => {
    if (name.length > 0 && version.length > 0) {
      add(name, version, host);
    }
    name = '';
    version = '';
    host = undefined;
  };

  for (const line of text.split(/\r?\n/)) {
    if (line.length === 0 || line.startsWith('#')) {
      continue;
    }
    if (!line.startsWith(' ')) {
      flush();
      if (!line.endsWith(':')) {
        continue;
      }
      const first = unquote(line.slice(0, -1).split(',')[0] ?? '');
      // `alias@npm:real@^1` is installed as `alias` and is `real`.
      const aliased = /@npm:((?:@[^/@]+\/)?[^@]+)@/.exec(first);
      name = aliased?.[1] ?? nameOfSpec(first);
      continue;
    }
    // Two spaces exactly: deeper is a dependency list, where `version` is a name.
    const field = /^ {2}(version|resolved|resolution):?\s+(.+)$/.exec(line);
    if (field === null) {
      continue;
    }
    const value = unquote(field[2] ?? '');
    if (field[1] === 'version') {
      version = value;
    } else if (field[1] === 'resolved') {
      host = hostOf(value);
    } else {
      // Berry: `resolution: "real@npm:1.2.3"`; anything but `npm:` is not from a registry.
      const protocol = /^((?:@[^/@]+\/)?[^@]+)@([a-z]+):/.exec(value);
      if (protocol !== null) {
        if (protocol[2] === 'npm') {
          name = protocol[1] ?? name;
        } else {
          name = '';
        }
      }
    }
  }
  flush();
}

/**
 * pnpm. Only the keys of `packages:` (and `snapshots:`) are needed, and they
 * carry both halves: `/name/1.2.3` (v5), `/name@1.2.3` (v6), `name@1.2.3`
 * (v9), each possibly followed by the peers it was resolved against.
 */
function pnpmLock(text: string, add: Add): void {
  let inPackages = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^\S/.test(line)) {
      inPackages = line.startsWith('packages:') || line.startsWith('snapshots:');
      continue;
    }
    if (!inPackages) {
      continue;
    }
    const key = /^ {2}(\S.*):\s*$/.exec(line);
    if (key === null) {
      continue;
    }
    const raw = unquote(key[1] ?? '');
    // v5: `/name/1.2.3`, with `_peer@x` after it. Tried first, because a `_`
    // or an `@` in that suffix would otherwise read as part of the name.
    const v5 = /^\/((?:@[^/]+\/)?[^/@]+)\/(\d+\.\d+\.\d+[^_/]*)(?:_.*)?$/.exec(raw);
    if (v5 !== null) {
      add(v5[1] ?? '', v5[2] ?? '');
      continue;
    }
    const spec = (raw.startsWith('/') ? raw.slice(1) : raw).replace(/\(.*$/, ''); // `(react@18.2.0)` — peers
    const at = spec.indexOf('@', 1);
    if (at !== -1) {
      add(spec.slice(0, at), spec.slice(at + 1));
    }
  }
}

/**
 * Bun's text lockfile: JSON with trailing commas, one package to a line —
 * `"name": ["name@1.2.3", …]`. Read by line so the commas do not matter.
 */
function bunLock(text: string, add: Add): void {
  for (const line of text.split(/\r?\n/)) {
    const entry = /^\s+"[^"]+":\s*\["((?:@[^/"@]+\/)?[^"@]+)@([^"]+)"/.exec(line);
    if (entry !== null) {
      add(entry[1] ?? '', entry[2] ?? '');
    }
  }
}

/** The hosts whose packages anyone can look up. */
const PUBLIC_HOSTS: ReadonlySet<string> = new Set([
  'registry.npmjs.org',
  'registry.yarnpkg.com',
]);

/**
 * Whether a package's name may be sent to a public advisory feed: not when the
 * lockfile says it came from somewhere private, and not when its scope is one
 * the user called private.
 */
export function isPublicPackage(
  pkg: LockedPackage,
  privateScopes: readonly string[] = [],
): boolean {
  if (pkg.host !== undefined && !PUBLIC_HOSTS.has(pkg.host)) {
    return false;
  }
  return !privateScopes.some(
    (scope) => pkg.name === scope || pkg.name.startsWith(`${scope}/`),
  );
}

/** The packages in `after` that `before` did not pin at that version. */
export function addedPackages(
  before: readonly LockedPackage[],
  after: readonly LockedPackage[],
): LockedPackage[] {
  const known = new Set(before.map((pkg) => `${pkg.name}@${pkg.version}`));
  return after.filter((pkg) => !known.has(`${pkg.name}@${pkg.version}`));
}
