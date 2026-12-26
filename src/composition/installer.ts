import { readFileSync, realpathSync, statSync } from 'node:fs';
import { basename, delimiter, dirname, isAbsolute, join, resolve, sep } from 'node:path';
import type { InstallerProfile } from '../domain/installer.js';

/**
 * The package managers whose own work `guard` sets apart, by the command that
 * starts them and the name their own `package.json` carries.
 *
 * Bun is absent on purpose: it is not written in JavaScript, so there is
 * nothing of its own for the monitor to have recorded.
 */
const INSTALLERS: Readonly<Record<string, string>> = {
  npm: 'npm',
  npx: 'npm',
  pnpm: 'pnpm',
  pnpx: 'pnpm',
  yarn: 'yarn',
  yarnpkg: 'yarn',
};

/** `npm`, `npm.cmd`, `/usr/local/bin/npm` → `npm`. */
function commandName(command: string): string {
  return basename(command)
    .toLowerCase()
    .replace(/\.(?:cmd|exe|ps1|c?js)$/, '');
}

function isFile(path: string): boolean {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

/** Where a command would be run from: the path given, or the first on `PATH`. */
function whereIs(command: string, env: NodeJS.ProcessEnv, cwd: string): string | null {
  if (isAbsolute(command) || command.includes('/') || command.includes('\\')) {
    const path = resolve(cwd, command);
    return isFile(path) ? path : null;
  }
  const extensions = process.platform === 'win32' ? ['.cmd', '.exe', ''] : [''];
  for (const directory of (env['PATH'] ?? env['Path'] ?? '').split(delimiter)) {
    if (directory === '') {
      continue;
    }
    for (const extension of extensions) {
      const candidate = join(directory, `${command}${extension}`);
      if (isFile(candidate)) {
        return candidate;
      }
    }
  }
  return null;
}

function packageNameAt(directory: string): string | null {
  try {
    const manifest = JSON.parse(
      readFileSync(join(directory, 'package.json'), 'utf8'),
    ) as {
      name?: unknown;
    };
    return typeof manifest.name === 'string' ? manifest.name : null;
  } catch {
    return null;
  }
}

/**
 * The directory a package manager's own code is in, from the file that starts
 * it.
 *
 * `…/bin/npm` is a link to `…/lib/node_modules/npm/bin/npm-cli.js`: follow it,
 * and walk up to the `package.json` that says `npm`. On Windows the file on
 * `PATH` is `npm.cmd`, with the package in `node_modules\npm` beside it.
 *
 * The directory is found from the command that is about to be run — not from a
 * name in a stack, and not from an environment variable, both of which the
 * code being watched could set.
 */
function rootOf(binary: string, name: string): string | null {
  let real: string;
  try {
    real = realpathSync(binary);
  } catch {
    return null;
  }
  let directory = dirname(real);
  for (let depth = 0; depth < 4; depth += 1) {
    if (packageNameAt(directory) === name) {
      return directory;
    }
    const parent = dirname(directory);
    if (parent === directory) {
      break;
    }
    directory = parent;
  }
  const beside = join(dirname(real), 'node_modules', name);
  if (packageNameAt(beside) === name) {
    try {
      return realpathSync(beside);
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Where a package manager keeps what it downloads. Its own directories: what
 * it writes there is the install, and nothing a project chose the place of.
 */
function storesOf(
  name: string,
  env: NodeJS.ProcessEnv,
  home: string,
  cwd: string,
  args: readonly string[],
): string[] {
  const set = (...values: readonly (string | undefined)[]): string[] =>
    values.filter((value): value is string => value !== undefined && isAbsolute(value));
  switch (name) {
    case 'npm':
      return set(env['npm_config_cache'] ?? env['NPM_CONFIG_CACHE'], join(home, '.npm'));
    case 'pnpm':
      return set(
        // A store the person running the install chose: on the command line or
        // in the environment. Not one named in the project's own `.npmrc` —
        // that is a place the project chose, and is left to be granted.
        storeDirArgument(args, cwd),
        env['npm_config_store_dir'] ?? env['NPM_CONFIG_STORE_DIR'],
        env['pnpm_config_store_dir'],
        // On a volume other than the home directory's, pnpm keeps its store at
        // the top of that volume, which is some directory above the project.
        ...ancestorsOf(cwd).map((above) => join(above, '.pnpm-store')),
        env['PNPM_HOME'],
        env['XDG_DATA_HOME'] === undefined
          ? undefined
          : join(env['XDG_DATA_HOME'], 'pnpm'),
        env['XDG_CACHE_HOME'] === undefined
          ? undefined
          : join(env['XDG_CACHE_HOME'], 'pnpm'),
        env['XDG_STATE_HOME'] === undefined
          ? undefined
          : join(env['XDG_STATE_HOME'], 'pnpm'),
        join(home, '.local', 'share', 'pnpm'),
        join(home, '.local', 'state', 'pnpm'),
        join(home, '.cache', 'pnpm'),
        join(home, 'Library', 'pnpm'),
        join(home, 'Library', 'Caches', 'pnpm'),
        env['LOCALAPPDATA'] === undefined ? undefined : join(env['LOCALAPPDATA'], 'pnpm'),
        env['LOCALAPPDATA'] === undefined
          ? undefined
          : join(env['LOCALAPPDATA'], 'pnpm-cache'),
      );
    case 'yarn':
      return set(
        env['YARN_CACHE_FOLDER'],
        join(home, '.cache', 'yarn'),
        join(home, 'Library', 'Caches', 'Yarn'),
        join(home, '.yarn'),
        env['LOCALAPPDATA'] === undefined
          ? undefined
          : join(env['LOCALAPPDATA'], 'Yarn', 'Cache'),
      );
    default:
      return [];
  }
}

/** `--store-dir <path>` or `--store-dir=<path>`, made absolute from `cwd`. */
function storeDirArgument(args: readonly string[], cwd: string): string | undefined {
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] as string;
    if (arg === '--') {
      return undefined;
    }
    if (arg === '--store-dir') {
      const next = args[index + 1];
      return next === undefined ? undefined : resolve(cwd, next);
    }
    if (arg.startsWith('--store-dir=')) {
      return resolve(cwd, arg.slice('--store-dir='.length));
    }
  }
  return undefined;
}

/** `cwd` and every directory above it. */
function ancestorsOf(cwd: string): string[] {
  const all: string[] = [];
  let current = resolve(cwd);
  for (let depth = 0; depth < 64; depth += 1) {
    all.push(current);
    const above = dirname(current);
    if (above === current) {
      break;
    }
    current = above;
  }
  return all;
}

/** A directory and, when it is reached through a link, where it really is. */
function withReal(paths: readonly string[]): string[] {
  const all = new Set<string>();
  for (const path of paths) {
    all.add(path);
    try {
      all.add(realpathSync(path));
    } catch {
      /* not there yet: the path as given is all there is */
    }
  }
  return [...all];
}

export interface InstallerInputs {
  readonly command: string;
  readonly env: NodeJS.ProcessEnv;
  readonly cwd: string;
  /** The home directory the install will see. */
  readonly home: string;
  /** The registry hosts this install is configured to reach. */
  readonly registries: readonly string[];
  /** The command's own arguments: where `--store-dir` is, when it is given. */
  readonly args?: readonly string[];
  /**
   * `run` only: also read the project's own scripts, so that the package
   * manager starting one of them is not reported as a finding.
   */
  readonly ownScripts?: boolean;
}

/** The scripts of the project's own `package.json`, as they are right now. */
function projectScripts(cwd: string): string[] {
  try {
    const manifest: unknown = JSON.parse(readFileSync(join(cwd, 'package.json'), 'utf8'));
    const scripts =
      typeof manifest === 'object' && manifest !== null
        ? (manifest as { scripts?: unknown }).scripts
        : undefined;
    if (typeof scripts !== 'object' || scripts === null) {
      return [];
    }
    return Object.values(scripts).filter(
      (script): script is string =>
        typeof script === 'string' && script.trim().length > 0,
    );
  } catch {
    return [];
  }
}

/**
 * Which package manager a command is, and where it lives — or null when the
 * command is not one whose own work can be told apart (`sh -c "npm ci"`, a
 * `make` target, Bun). Then nothing is set apart and the report is whole, as
 * it always was.
 */
export function installerProfile(inputs: InstallerInputs): InstallerProfile | null {
  const name = INSTALLERS[commandName(inputs.command)];
  if (name === undefined) {
    return null;
  }
  const binary = whereIs(inputs.command, inputs.env, inputs.cwd);
  const root = binary === null ? null : rootOf(binary, name);
  if (root === null) {
    return null;
  }
  let project = inputs.cwd;
  try {
    project = realpathSync(inputs.cwd);
  } catch {
    /* as given */
  }
  const projects = project === inputs.cwd ? [project] : [project, inputs.cwd];
  // A package manager found inside the project it is about to install into is
  // one of that project's dependencies — `node_modules/.bin` came first on
  // `PATH`, as it does under `npm run`. It may be exactly what it says. It is
  // also what a dependency with a `bin` called `npm` looks like, so its work
  // is not set apart: the report stays whole.
  if (projects.some((each) => root === each || root.startsWith(`${each}${sep}`))) {
    return null;
  }
  return {
    name,
    roots: [root],
    registries: inputs.registries,
    projects,
    stores: withReal(
      storesOf(name, inputs.env, inputs.home, inputs.cwd, inputs.args ?? []),
    ),
    ...(inputs.ownScripts === true ? { scripts: projectScripts(inputs.cwd) } : {}),
  };
}
