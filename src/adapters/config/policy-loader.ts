import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { PERMISSIVE_POLICY, type Policy } from '../../domain/policy.js';
import type { PolicyLoader } from '../../application/ports.js';
import { applyModeOverride, normalizePolicy } from './normalize-policy.js';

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
  /** Sink for load warnings; defaults to stderr. */
  readonly warn?: (message: string) => void;
}

/**
 * The async loader used by the CLI. Dynamically imports the config module,
 * takes its default export, and normalises it. Failures degrade to the
 * permissive policy with a warning — a broken config must never crash the run.
 */
export class FileConfigPolicyLoader implements PolicyLoader {
  private readonly configPath: string | null;
  private readonly env: Env;
  private readonly importer: ConfigImporter;
  private readonly warn: (message: string) => void;

  constructor(options: FileConfigPolicyLoaderOptions) {
    this.configPath = options.configPath;
    this.env = options.env ?? process.env;
    this.importer = options.importer ?? defaultImporter;
    this.warn = options.warn ?? ((message) => process.stderr.write(`${message}\n`));
  }

  async load(): Promise<Policy> {
    let policy = PERMISSIVE_POLICY;
    if (this.configPath !== null) {
      try {
        const module = await this.importer(this.configPath);
        policy = normalizePolicy(extractConfig(module));
      } catch (error) {
        this.warn(
          `dephawk: failed to load config from ${this.configPath}: ${describe(error)}`,
        );
        policy = PERMISSIVE_POLICY;
      }
    }
    return applyModeOverride(policy, this.env['DEPHAWK_MODE']);
  }
}

function defaultImporter(specifier: string): Promise<unknown> {
  return import(pathToFileURL(resolve(specifier)).href);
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
