/**
 * Keeping dephawk attached to the processes a monitored process starts.
 *
 * `dephawk run` and `dephawk guard` monitor a subtree by putting
 * `--import …/register.js` in `NODE_OPTIONS` and dephawk's own settings in
 * `DEPHAWK_*`, both of which children inherit. Inheritance is the whole
 * mechanism — and anything the monitored code can inherit, it can also decline
 * to pass on:
 *
 * ```js
 * const clean = { ...process.env };
 * delete clean.NODE_OPTIONS;
 * spawnSync(process.execPath, ['payload.js'], { env: clean });   // unwatched
 * ```
 *
 * The spawn itself is recorded, but everything the child does is invisible: no
 * interceptors were ever installed in it. Deleting the variables from
 * `process.env` and spawning with no explicit env does the same thing.
 *
 * These helpers are pure string/object transforms so the merge rules can be
 * tested without spawning anything.
 */
import { fileURLToPath } from 'node:url';
import { loadBuiltin } from './support.js';

/**
 * The file a `deno` child is reached through, beside `register.js`.
 *
 * Deno has no variable of its own that loads code, but it reads `--require`
 * from `NODE_OPTIONS` (and ignores `--import` there). So `NODE_OPTIONS` carries
 * both: `--import register.js` for Node, and `--require deno-preload.cjs`,
 * which loads the same monitor when the runtime is Deno and is an empty file
 * to Node. An environment is inherited however a child is started — through a
 * shell, under another name — which an argument on the command line is not.
 */
export const DENO_PRELOAD = 'deno-preload.cjs';

/** `--require <path>` for the preload beside `registerUrl`, or null if it is not there. */
export function denoRequireFragment(registerUrl: string): string | null {
  let path: string;
  try {
    path = fileURLToPath(new URL(`./${DENO_PRELOAD}`, registerUrl));
  } catch {
    return null;
  }
  // A `--require` of a file that is not there stops every Node process in the
  // tree at start-up. Better no Deno children than that.
  // `fs` through `loadBuiltin`, never a static `import`: this file is part of
  // `register.js`, and an ES import of `node:fs` there makes the runtime build
  // the module's ES facade before anything is patched — after which every
  // `import { readFileSync } from 'node:fs'` in a dependency gets the original.
  // (The red-team suite caught exactly that, on Bun, when this was an import.)
  const fs = loadBuiltin<{ existsSync(path: string): boolean }>('fs');
  if (!fs.existsSync(path)) {
    return null;
  }
  const quoted = /[\s"\\]/.test(path)
    ? `"${path.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`
    : path;
  return `--require ${quoted}`;
}

/** The parts of the environment that must reach every child process. */
export interface MonitoringEnv {
  /**
   * Fragments that must appear in the child's `NODE_OPTIONS`: the `--import`
   * that loads dephawk and, on a hardened run, the permission-model flags.
   */
  readonly imports: readonly string[];
  /**
   * Fragments that belong in `NODE_OPTIONS` and nowhere else: the `--require`
   * of dephawk's Deno preload. Deno reads `--require` from `NODE_OPTIONS` (and
   * ignores `--import` there), so it is how a `deno` child is reached; Node
   * loads the file and finds nothing in it. Kept apart from `imports` because
   * those also become a worker's `execArgv`, where this has no business.
   */
  readonly requires?: readonly string[];
  /** `DEPHAWK_*` variables, captured before untrusted code could touch them. */
  readonly variables: Readonly<Record<string, string>>;
}

const IMPORT_FLAG = /--import(?:=|\s+)(\S+)/g;
/** dephawk's own `--require` of its Deno preload, quoted or not. */
const DENO_REQUIRE_FLAG =
  /--require(?:=|\s+)(?:"(?:[^"\\]|\\.)*deno-preload\.cjs"|\S*deno-preload\.cjs)/g;
/**
 * Node's permission-model flags. A hardened run (`dephawk run --harden`) puts
 * them in `NODE_OPTIONS`, and they are part of what a child must not be
 * started without: a spawn that drops them drops the ceiling.
 */
const PERMISSION_FLAG = /--(?:permission|allow-[a-z-]+(?:=\S+)?)(?=\s|$)/g;
const DEPHAWK_PREFIX = 'DEPHAWK_';

/**
 * Bun's half of the attachment, pinned to the value dephawk started with when
 * it is present at all (a Node-only run has neither, so nothing changes there).
 * `BUN_OPTIONS` carries the `--preload` of `register.js`; `BUN_JSC_useTailCalls`
 * keeps dependency frames on the stack. A child spawned with either removed or
 * flipped would run unmonitored, or monitored but unattributable. Restored as an
 * exact value: a child's own extra `BUN_OPTIONS` flags lose out to monitoring,
 * the conservative side to err on.
 */
const PINNED: ReadonlySet<string> = new Set(['BUN_OPTIONS', 'BUN_JSC_useTailCalls']);

/**
 * Snapshot what monitoring needs from `env`.
 *
 * Taken once at install time, which is before any dependency has run, so the
 * snapshot is what dephawk was actually started with rather than whatever the
 * environment has been edited into by the time a spawn happens.
 *
 * `registerUrl` covers the `node --import dephawk/register app.js` form, where
 * the flag was passed on the command line and never appears in `NODE_OPTIONS`
 * for us to find.
 */
export function captureMonitoringEnv(
  env: NodeJS.ProcessEnv,
  registerUrl?: string,
): MonitoringEnv {
  const options = env['NODE_OPTIONS'] ?? '';
  const imports = [...options.matchAll(IMPORT_FLAG)].map((match) => match[0]);

  if (registerUrl !== undefined && !imports.some((flag) => flag.includes(registerUrl))) {
    imports.push(`--import ${registerUrl}`);
  }
  // Only when the model is on: a stray `--allow-fs-read` without `--permission`
  // means nothing to Node, and is not dephawk's to insist on.
  if (/--permission(?=\s|$)/.test(options)) {
    imports.push(...[...options.matchAll(PERMISSION_FLAG)].map((match) => match[0]));
  }

  const requires = [...options.matchAll(DENO_REQUIRE_FLAG)].map((match) => match[0]);
  // `node --import dephawk/register app.js`: nothing put the preload into
  // `NODE_OPTIONS`, and a `deno` child still has to find it there. Asked for
  // by its own path, not by "is there one already": a `--require` of some
  // other file that happens to be called `deno-preload.cjs` is not dephawk's,
  // and must not be the reason dephawk's is left out.
  if (registerUrl !== undefined) {
    const own = denoRequireFragment(registerUrl);
    if (own !== null && !requires.includes(own)) {
      requires.push(own);
    }
  }

  const variables: Record<string, string> = {};
  for (const [key, value] of Object.entries(env)) {
    if ((key.startsWith(DEPHAWK_PREFIX) || PINNED.has(key)) && value !== undefined) {
      variables[key] = value;
    }
  }

  return { imports, requires, variables };
}

/**
 * The monitoring entries missing from `env`, read key by key.
 *
 * Used for the inherited-environment case, where the alternative — copying
 * `process.env` and patching the copy — would touch every variable in it. That
 * copy goes through the env interceptor's proxy, so it reports the package as
 * having read every secret in the environment merely because it spawned
 * something. Reading only the handful of names we care about avoids inventing
 * findings that never happened.
 */
/**
 * The fragments that load dephawk, as opposed to the permission-model flags
 * that ride in `imports` beside them. Only these become a worker's `execArgv`:
 * a worker is under its process's permission model already, and a flag such as
 * `--permission` rewritten as `--import=--permission` is a module that does not
 * exist — which is how a hardened run with workers kept failed to start any
 * worker that named its own `execArgv` (0.16.0).
 */
function loaderFragments(monitoring: MonitoringEnv): readonly string[] {
  return monitoring.imports.filter((fragment) => fragment.startsWith('--import'));
}

/** Everything that must be in a child's `NODE_OPTIONS`. */
function nodeOptionFragments(monitoring: MonitoringEnv): readonly string[] {
  return [...monitoring.imports, ...(monitoring.requires ?? [])];
}

export function missingMonitoring(
  env: NodeJS.ProcessEnv,
  monitoring: MonitoringEnv,
): readonly (readonly [string, string])[] {
  const missing: (readonly [string, string])[] = [];

  for (const [key, value] of Object.entries(monitoring.variables)) {
    if (env[key] !== value) {
      missing.push([key, value]);
    }
  }

  const nodeOptions = env['NODE_OPTIONS'] ?? '';
  const absent = nodeOptionFragments(monitoring).filter(
    (flag) => !nodeOptions.includes(flag),
  );
  if (absent.length > 0) {
    missing.push([
      'NODE_OPTIONS',
      [nodeOptions, ...absent].filter((part) => part !== '').join(' '),
    ]);
  }

  return missing;
}

/** The outcome of putting monitoring back into a worker's options. */
export interface RestoredWorkerOptions {
  readonly options: Record<string, unknown>;
  /** What was missing and had to be put back (`execArgv`, `NODE_OPTIONS`, …). */
  readonly restored: readonly string[];
}

/**
 * Return `options` with monitoring guaranteed for a `worker_threads.Worker`, and
 * say what was put back. A copy — the caller's object is never mutated.
 *
 * A worker declines inheritance through two doors, and both had to be closed:
 *
 * ```js
 * new Worker('payload.js', { execArgv: [] })   // no --import: unmonitored
 * new Worker('payload.js', { env: {} })        // no NODE_OPTIONS: unmonitored
 * ```
 *
 * Only an *explicit* value can be short of anything: no `execArgv` inherits
 * `process.execArgv`, and no `env` (or `SHARE_ENV`) inherits the parent
 * environment, both of which already carry monitoring.
 */
export function restoreWorkerOptions(
  options: Record<string, unknown>,
  monitoring: MonitoringEnv,
  baseExecArgv: readonly string[] = [],
  /** False on a runtime whose workers do not take loader flags in `execArgv`. */
  viaExecArgv = true,
): RestoredWorkerOptions {
  const patched: Record<string, unknown> = { ...options };
  const restored: string[] = [];

  const execArgv = options['execArgv'];
  const explicit = Array.isArray(execArgv)
    ? execArgv.filter((arg): arg is string => typeof arg === 'string')
    : null;

  // `new Worker(code, { eval: 1 })` runs code just as `eval: true` does — any
  // truthy value enables it — so the reattach has to trigger on truthiness, not
  // on a strict `=== true` a dependency sidesteps with `eval: 1`.
  if (!viaExecArgv) {
    /* only the environment can be put back here */
  } else if (options['eval']) {
    // An `eval` worker does not honour `--import` in execArgv — verified on Node
    // 20 and 22 — and with no execArgv it inherits `process.execArgv`, whose
    // `--import` is equally useless to it. So it runs entirely unmonitored unless
    // we switch to `--require`, which it does honour (register.js has no
    // top-level await, so it loads through `require`). We seed from whatever
    // execArgv would otherwise apply — the caller's, or the parent's — so any
    // other flags on it survive.
    const base = explicit ?? [...baseExecArgv];
    const missing = loaderFragments(monitoring)
      .map(asRequireFlag)
      .filter((flag) => !execArgvLoads(base, flag));
    if (missing.length > 0) {
      patched['execArgv'] = [...base, ...missing];
      restored.push('execArgv');
    }
  } else if (explicit !== null) {
    // A file-based worker with an explicit execArgv: `--import` works for it,
    // and only an explicit array can be missing the flag (no array inherits the
    // parent's, which already carries monitoring).
    const missing = loaderFragments(monitoring)
      .map(asExecArgvFlag)
      .filter((flag) => !execArgvLoads(explicit, flag));
    if (missing.length > 0) {
      patched['execArgv'] = [...explicit, ...missing];
      restored.push('execArgv');
    }
  }

  const env = options['env'];
  if (typeof env === 'object' && env !== null && !Array.isArray(env)) {
    const result = restoreMonitoring(env as NodeJS.ProcessEnv, monitoring);
    if (result.restored.length > 0) {
      patched['env'] = result.env;
      restored.push(...result.restored);
    }
  }

  return { options: patched, restored };
}

/**
 * Whether `argv` already loads exactly what `flag` (`--require=<path>` or
 * `--import=<path>`) asks for — the `--flag=value` element itself, or the
 * two-element `--flag value` form. A *substring* check was the bug: an unrelated
 * flag such as `--conditions=<registerPath>` embeds the path and satisfied
 * `arg.includes(path)`, so the reattach thought monitoring was present and never
 * added its own `--require`, leaving the worker unmonitored even under `eval`.
 */
function execArgvLoads(argv: readonly string[], flag: string): boolean {
  const eq = flag.indexOf('=');
  const name = flag.slice(0, eq); // --require / --import
  const value = flag.slice(eq + 1); // the path or url
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === flag) {
      return true; // --require=<path>
    }
    if (argv[i] === name && argv[i + 1] === value) {
      return true; // --require <path>
    }
  }
  return false;
}

/**
 * `--import <url>` as a single `execArgv` entry. `NODE_OPTIONS` is one string
 * and tolerates the space-separated form; an argv array does not, because each
 * element is exactly one argument.
 */
function asExecArgvFlag(fragment: string): string {
  return `--import=${fragment.replace(/^--import(?:=|\s+)/, '')}`;
}

/**
 * `--require <path>` for an `eval` worker, which honours `--require` where it
 * ignores `--import`. The import fragment names a `file://` URL; `--require`
 * wants a filesystem path.
 */
function asRequireFlag(fragment: string): string {
  const url = fragment.replace(/^--import(?:=|\s+)/, '');
  const path = url.startsWith('file:') ? fileURLToPath(url) : url;
  return `--require=${path}`;
}

/** The outcome of putting monitoring back into an environment. */
export interface RestoredEnv {
  readonly env: NodeJS.ProcessEnv;
  /** Names that were missing or altered, and had to be put back. */
  readonly restored: readonly string[];
}

/**
 * Return `childEnv` with monitoring guaranteed present, and say what was put
 * back.
 *
 * Existing `NODE_OPTIONS` content is preserved and the missing `--import`
 * fragments appended, so a caller that sets its own flags keeps them. A caller
 * that deliberately built a minimal environment keeps that too — it just gains
 * dephawk, which is what being monitored means.
 */
export function restoreMonitoring(
  childEnv: NodeJS.ProcessEnv,
  monitoring: MonitoringEnv,
): RestoredEnv {
  const env: NodeJS.ProcessEnv = { ...childEnv };
  const restored: string[] = [];

  for (const [key, value] of Object.entries(monitoring.variables)) {
    if (env[key] !== value) {
      env[key] = value;
      restored.push(key);
    }
  }

  const nodeOptions = env['NODE_OPTIONS'] ?? '';
  const missing = nodeOptionFragments(monitoring).filter(
    (flag) => !nodeOptions.includes(flag),
  );
  if (missing.length > 0) {
    env['NODE_OPTIONS'] = [nodeOptions, ...missing]
      .filter((part) => part !== '')
      .join(' ');
    restored.push('NODE_OPTIONS');
  }

  return { env, restored };
}
