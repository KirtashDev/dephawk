import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { PERMISSIVE_POLICY, type Policy } from '../../domain/policy.js';
import type { PolicyLoader } from '../../application/ports.js';
import { applyModeOverride, normalizePolicy } from './normalize-policy.js';
import { loadBuiltin } from '../interceptors/support.js';

// Not a static import: this module is part of the register bundle, and a
// built-in that bundle imports statically is one a dependency can get an
// unpatched copy of (see `loadBuiltin`).
const { existsSync } = loadBuiltin('node:fs') as {
  existsSync: (path: string) => boolean;
};

type Env = Record<string, string | undefined>;

/**
 * The env-JSON loader used by the `--import` entrypoint.
 *
 * The CLI resolves the (possibly async ESM) config file *before* spawning the
 * child and passes the already-resolved policy as JSON in `DEPHAWK_POLICY`.
 * This keeps `register.ts` free of async config resolution — the crux of
 * requirement #5. `DEPHAWK_MODE` still overrides the mode last.
 */
/**
 * Synchronously resolve the policy from env vars. Split out so the `--import`
 * entrypoint can install interceptors *during module evaluation* — before any
 * application code runs — with no `await` and no microtask gap.
 */
export function resolveEnvPolicy(env: Env): Policy {
  const json = env['DEPHAWK_POLICY'];
  const policy =
    json !== undefined && json.length > 0 ? safeParse(json) : PERMISSIVE_POLICY;

  // `DEPHAWK_MODE` may only *tighten* the mode here, never loosen it. On this
  // path — the `--import` entrypoint, inherited by every child in the tree — a
  // looser value is an attack, not a preference: a dependency that spawns a
  // child with `DEPHAWK_MODE=observe` used to downgrade that child out of
  // enforce and run its blocked-by-default calls freely, since the policy JSON
  // is re-attached to children but the mode was applied on top of it afterward.
  // Tightening (observe → enforce) is always safe and stays honoured. The CLI's
  // own `--observe` flag loosens the mode where it is meant to — at the top
  // level, before the policy is pinned — through {@link FileConfigPolicyLoader},
  // not here.
  if (policy.mode === 'enforce') {
    return policy;
  }
  return applyModeOverride(policy, env['DEPHAWK_MODE']);
}

export class EnvPolicyLoader implements PolicyLoader {
  private readonly env: Env;

  constructor(env: Env = process.env) {
    this.env = env;
  }

  load(): Promise<Policy> {
    return Promise.resolve(resolveEnvPolicy(this.env));
  }
}

export type ConfigImporter = (specifier: string) => Promise<unknown>;

export interface FileConfigPolicyLoaderOptions {
  /** Absolute or cwd-relative path to the config module, or null for none. */
  readonly configPath: string | null;
  readonly env?: Env;
  /** Injectable importer (defaults to dynamic `import()`), for testability. */
  readonly importer?: ConfigImporter;
  /**
   * @deprecated Not called any more: a config that does not load is an error
   * ({@link ConfigLoadError}), not a warning. Kept so existing callers compile.
   */
  readonly warn?: (message: string) => void;
}

/**
 * A policy file that was named, or found, and could not be used.
 *
 * Thrown instead of falling back to the permissive policy: the fallback is
 * observe mode with nothing denied, so an `enforce` policy with a stray
 * character in it ran its command with no protection at all, behind one line
 * on stderr and exit code 0. See docs/adr/0026.
 */
export class ConfigLoadError extends Error {
  readonly configPath: string;

  constructor(configPath: string, reason: string) {
    super(`cannot use the policy at ${configPath}: ${reason}`);
    this.name = 'ConfigLoadError';
    this.configPath = configPath;
  }
}

/** The top-level keys a policy file can carry. One of them has to be there. */
const POLICY_KEYS = ['mode', 'authority', 'default', 'packages'] as const;

/**
 * The async loader used by the CLI. Dynamically imports the config module,
 * takes its default export, and normalises it.
 *
 * With no config file the policy is the permissive one. With a file, the
 * policy is that file's or the load fails ({@link ConfigLoadError}) — never
 * something else in its place.
 */
export class FileConfigPolicyLoader implements PolicyLoader {
  private readonly configPath: string | null;
  private readonly env: Env;
  private readonly importer: ConfigImporter;

  constructor(options: FileConfigPolicyLoaderOptions) {
    this.configPath = options.configPath;
    this.env = options.env ?? process.env;
    this.importer = options.importer ?? defaultImporter;
  }

  async load(): Promise<Policy> {
    const policy =
      this.configPath === null ? PERMISSIVE_POLICY : await this.read(this.configPath);
    return applyModeOverride(policy, this.env['DEPHAWK_MODE']);
  }

  private async read(configPath: string): Promise<Policy> {
    let module: unknown;
    try {
      module = await this.importer(configPath);
    } catch (error) {
      throw new ConfigLoadError(configPath, describe(error));
    }
    return normalizePolicy(usable(configPath, extractConfig(module)));
  }
}

/**
 * The exported value, or the reason it cannot be a policy.
 *
 * `normalizePolicy` drops what it does not understand, and for a grant that is
 * the safe direction: a rule that is dropped is a rule that is not granted.
 * Three things are different, because dropping them leaves the run in observe
 * mode with nothing said about it:
 *
 *  - a value that is not an object at all;
 *  - an object with none of the keys a policy has — `module.export = {…}`, or
 *    a named export where the default one was meant;
 *  - a `mode` that is neither of the two modes — `'enforced'`.
 */
function usable(configPath: string, config: unknown): Record<string, unknown> {
  if (typeof config !== 'object' || config === null || Array.isArray(config)) {
    throw new ConfigLoadError(
      configPath,
      `it exports ${config === null ? 'null' : Array.isArray(config) ? 'an array' : `a ${typeof config}`}, not a policy object`,
    );
  }
  const record = config as Record<string, unknown>;
  if (!POLICY_KEYS.some((key) => key in record)) {
    throw new ConfigLoadError(
      configPath,
      `it exports none of ${POLICY_KEYS.join(', ')} — the policy has to be the default export (or module.exports)`,
    );
  }
  const mode = record['mode'];
  if (mode !== undefined && mode !== 'observe' && mode !== 'enforce') {
    throw new ConfigLoadError(
      configPath,
      `mode is ${typeof mode === 'string' ? JSON.stringify(mode) : `a ${typeof mode}`} — it has to be 'observe' or 'enforce'`,
    );
  }
  return record;
}

function defaultImporter(specifier: string): Promise<unknown> {
  const path = resolve(specifier);
  if (!existsSync(path)) {
    // Said here: the runtime's own words for it name dephawk's file as well,
    // which reads as if dephawk were the thing that is missing.
    return Promise.reject(new Error('there is no such file'));
  }
  return import(pathToFileURL(path).href);
}

/** Accept both `export default {...}` and `module.exports = {...}` shapes. */
function extractConfig(module: unknown): unknown {
  if (typeof module === 'object' && module !== null && 'default' in module) {
    return (module as { default: unknown }).default;
  }
  return module;
}

function safeParse(json: string): Policy {
  try {
    // The one place `installer` is kept: this JSON is what the CLI wrote.
    return normalizePolicy(JSON.parse(json), { fromCli: true });
  } catch {
    return PERMISSIVE_POLICY;
  }
}

function describe(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
