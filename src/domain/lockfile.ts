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
  return readLockfile(file, text).packages;
}

export interface ReadLockfile {
  readonly packages: LockedPackage[];
  /**
   * Whether the file was read as what its name says it is. `false` is a file
   * that is there and says nothing dephawk could follow — another encoding, a
   * format newer than this, a truncated write. Its zero packages are not "no
   * packages": nothing was checked.
   */
  readonly understood: boolean;
}

/** `parseLockfile`, and whether there was anything to parse. */
export function readLockfile(file: string, raw: string): ReadLockfile {
  // A byte-order mark is not part of any of these formats, and editors on
  // Windows write one.
  const text = raw.startsWith('\uFEFF') ? raw.slice(1) : raw;
  const found = new Map<string, LockedPackage>();
  let entries = 0;
  const add = (name: string, version: string, host?: string): void => {
    entries++;
    if (name.length === 0 || !EXACT_VERSION.test(version)) {
      return; // a git URL, a tarball, a workspace link — nothing a feed knows
    }
    const key = `${name}@${version}`;
    if (!found.has(key)) {
      found.set(key, host === undefined ? { name, version } : { name, version, host });
    }
  };

  let understood = false;
  if (file === 'package-lock.json' || file === 'npm-shrinkwrap.json') {
    understood = npmLock(text, add);
  } else if (file === 'yarn.lock') {
    yarnLock(text, add);
    // No entries is a project with no dependencies only if nothing but
    // comments and Berry's own header is in it.
    understood =
      entries > 0 ||
      !text
        .split(/\r?\n/)
        .some(
          (line) =>
            line.trim().length > 0 &&
            !line.startsWith('#') &&
            !line.startsWith(' ') &&
            line !== '__metadata:',
        );
  } else if (file === 'pnpm-lock.yaml') {
    pnpmLock(text, add);
    understood =
      entries > 0 ||
      (/^lockfileVersion:/m.test(text) && !/^(packages|snapshots):\s*$/m.test(text));
  } else if (file === 'bun.lock') {
    bunLock(text, add);
    understood = entries > 0 || /"packages"\s*:\s*\{\s*\}/.test(text);
  }
  return { packages: [...found.values()], understood };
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

/** Returns whether `text` was a lockfile at all. */
function npmLock(text: string, add: Add): boolean {
  let lock: unknown;
  try {
    lock = JSON.parse(text);
  } catch {
    return false;
  }
  if (!isRecord(lock)) {
    return false;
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
    return true;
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
  return isRecord(lock['dependencies']) || typeof lock['lockfileVersion'] === 'number';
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

/** Which packages the registry settings say do not come from a public registry. */
export interface PrivateRegistries {
  /** The registry everything comes from, unless a scope says otherwise, is private. */
  readonly everything: boolean;
  /** `@scope` → whether its registry is private. A scope not here follows `everything`. */
  readonly scopes: Readonly<Record<string, boolean>>;
}

export const NO_PRIVATE_REGISTRIES: PrivateRegistries = { everything: false, scopes: {} };

/**
 * Read which registries are private out of `.npmrc` / `.yarnrc.yml` texts and
 * the environment. Later texts do not override earlier ones: give them nearest
 * first (the project's, then the home directory's).
 */
export function privateRegistries(
  configs: readonly string[],
  env: Readonly<Record<string, string | undefined>> = {},
): PrivateRegistries {
  let everything: boolean | undefined;
  const scopes: Record<string, boolean> = Object.create(null) as Record<string, boolean>;
  const isPrivate = (url: string): boolean | undefined => {
    const host = hostOf(unquote(url));
    return host === undefined ? undefined : !PUBLIC_HOSTS.has(host);
  };
  const say = (scope: string | undefined, url: string): void => {
    const answer = isPrivate(url);
    if (answer === undefined) {
      return;
    }
    if (scope === undefined) {
      everything ??= answer;
    } else {
      scopes[scope.toLowerCase()] ??= answer;
    }
  };
  for (const [name, value] of Object.entries(env)) {
    const match = /^npm_config_(?:(@[^:]+):)?registry$/i.exec(name);
    if (match !== null && value !== undefined) {
      say(match[1], value);
    } else if (name === 'YARN_NPM_REGISTRY_SERVER' && value !== undefined) {
      say(undefined, value);
    }
  }
  for (const text of configs) {
    let yarnScope: string | undefined;
    let inScopes = false;
    for (const line of text.split(/\r?\n/)) {
      const npmrc = /^\s*(?:(@[^:=\s]+):)?registry\s*=\s*(\S+)/.exec(line);
      if (npmrc !== null) {
        say(npmrc[1], npmrc[2] ?? '');
        continue;
      }
      if (/^npmScopes:\s*$/.test(line)) {
        inScopes = true;
        continue;
      }
      if (/^\S/.test(line)) {
        inScopes = false;
        const top = /^npmRegistryServer:\s*(\S+)/.exec(line);
        if (top !== null) {
          say(undefined, top[1] ?? '');
        }
        continue;
      }
      if (!inScopes) {
        continue;
      }
      const scope = /^ {2}["']?@?([^\s:"']+)["']?:\s*$/.exec(line);
      if (scope !== null) {
        yarnScope = `@${scope[1] ?? ''}`;
        continue;
      }
      const server = /^\s+npmRegistryServer:\s*(\S+)/.exec(line);
      if (server !== null && yarnScope !== undefined) {
        say(yarnScope, server[1] ?? '');
      }
    }
  }
  return { everything: everything ?? false, scopes };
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
  registries: PrivateRegistries = NO_PRIVATE_REGISTRIES,
): boolean {
  if (pkg.host !== undefined && !PUBLIC_HOSTS.has(pkg.host)) {
    return false;
  }
  // pnpm and Bun do not write down where a package came from, and Yarn Berry
  // only sometimes. What the lockfile does not say, the registry settings do.
  if (pkg.host === undefined) {
    const scope = pkg.name.startsWith('@')
      ? pkg.name.slice(0, pkg.name.indexOf('/'))
      : '';
    const scoped = scope.length > 0 ? registries.scopes[scope] : undefined;
    if (scoped === true || (scoped === undefined && registries.everything)) {
      return false;
    }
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
