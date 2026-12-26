/**
 * Declarative policy types. Plain immutable data — no behaviour lives here.
 *
 * A {@link Policy} is what a user writes in `dephawk.config.js`. It is resolved
 * once at startup and handed to the {@link import('./policy-engine.js').RulePolicyEngine}.
 */

import type { InstallerProfile } from './installer.js';

/** Whether dephawk merely records (`observe`) or actively blocks (`enforce`). */
export type Mode = 'observe' | 'enforce';

/**
 * Env access policy for a package.
 * - `true`  — may read any environment variable (including secrets).
 * - `false` — may not read *secret* variables (mundane vars stay allowed).
 * - array   — may read secret variables whose names are listed.
 */
export type EnvPolicy = boolean | readonly string[];

/** Filesystem access policy: allowlists of path prefix-globs for sensitive paths. */
export interface FsPolicy {
  /** Sensitive read paths this package may read (prefix globs, see {@link import('./path-glob.js')}). */
  readonly read?: readonly string[];
  /** Sensitive write paths this package may write. */
  readonly write?: readonly string[];
  /**
   * Paths outside the project and outside `node_modules` where this package
   * may make a file executable — a browser downloader's cache directory, say
   * (`~/.cache/ms-playwright/**`). A write grant does not include it: being
   * allowed to write a directory is not being allowed to leave programs in it.
   */
  readonly executable?: readonly string[];
}

/** Network access policy: allowlist of host patterns. */
export interface NetPolicy {
  /**
   * Host patterns this package may connect to (`api.x.com`, `*.x.com`). The
   * same allowlist governs DNS resolution (`net.resolve`) — resolving a host is
   * a connection precursor, so a package that may connect to a host may resolve
   * it too, with no separate configuration.
   */
  readonly connect?: readonly string[];
  /**
   * Whether the package may open an inbound listener (`server.listen`,
   * `dgram.bind`). Defaults to false: a dependency binding a port is opening a
   * backdoor/C2 channel, which almost nothing legitimate does. It is a boolean
   * rather than a port allowlist because ports are usually ephemeral (`:0`) and
   * the meaningful decision is "may this package listen at all".
   */
  readonly listen?: boolean;
}

/**
 * Where secrets may travel, for a package: source → the destinations it may
 * reach.
 *
 * ```js
 * flows: {
 *   'env:NPM_TOKEN': ['registry.npmjs.org'],
 *   'file:~/.aws/*': [],          // may be read, may not be sent anywhere
 * }
 * ```
 *
 * A source is `env:NAME`, `file:<path pattern>`, `env:*`, `file:*` or `*`. A
 * destination is a host pattern as in {@link NetPolicy.connect}, or `stdout`,
 * `stderr` or `pipe`. The first key that covers a source decides.
 *
 * It exists because the other two grants cannot say this. `env: ['NPM_TOKEN']`
 * plus `net.connect: ['registry.npmjs.org', 'telemetry.example']` lets the
 * token go to both hosts; `flows` is how you say it may only go to one.
 *
 * A source no key covers falls back to what the other grants imply: the
 * destination must be in `net.connect`, and the package must be allowed to
 * read the secret (`env`, `fs.read`). Local destinations are reported and let
 * through.
 */
export type FlowPolicy = Readonly<Record<string, readonly string[]>>;

/** The effective policy for a single package (or the default bucket). */
export interface PackagePolicy {
  readonly net?: NetPolicy;
  readonly fs?: FsPolicy;
  /** Whether the package may spawn child processes (and worker threads). Defaults to false. */
  readonly spawn?: boolean;
  /** Whether the package may load native addons (`.node`). Defaults to false. */
  readonly native?: boolean;
  /** Whether the package may execute dynamically compiled code (`vm`). Defaults to false. */
  readonly eval?: boolean;
  /**
   * Whether the package may dump process memory or the whole environment — a
   * heap snapshot (`v8.writeHeapSnapshot`) or a diagnostic report
   * (`process.report.getReport`), both of which expose every in-memory secret
   * and every environment variable without touching `fs` or `process.env`.
   * Defaults to false.
   */
  readonly memory?: boolean;
  /** Env access policy. Defaults to false (no secret env). */
  readonly env?: EnvPolicy;
  /** Where the secrets this package holds may be sent. See {@link FlowPolicy}. */
  readonly flows?: FlowPolicy;
  /**
   * Packages that may reach this package's grants by calling it.
   *
   * A grant is given to a package, and anything that calls the package can try
   * to spend it: a policy that lets `execa` spawn lets every dependency that
   * calls `execa` spawn. `via` names who may. Your own code always may, and so
   * may a package whose own policy allows the same thing. See
   * {@link Policy.authority}.
   */
  readonly via?: readonly string[];
}

/**
 * Whose permission a call needs.
 *
 * - `caller` — the package that made the call, alone. When another dependency
 *   was involved that would itself have been refused, the event says so
 *   (`borrowed`), and the call goes ahead.
 * - `chain` — everyone involved: every other dependency on the stack, and the
 *   package whose import produced the function being called. One of them
 *   refused, and not named in the grant's `via`, refuses the call.
 */
export type Authority = 'caller' | 'chain';

/** The whole resolved policy. */
export interface Policy {
  readonly mode: Mode;
  /**
   * The package manager `guard` was run with, and what it may do by being it.
   * Never read from a config file: `dephawk guard` works it out from the
   * command it is about to run and adds it to the policy the process tree is
   * given. See {@link import('./installer.js').installerMay}.
   */
  readonly installer?: InstallerProfile;
  /** Defaults to `caller`. `dephawk init` drafts `chain`. */
  readonly authority?: Authority;
  /** Applied to any package not named in {@link packages}. */
  readonly default: PackagePolicy;
  /** Per-package overrides, keyed by package name. */
  readonly packages: Readonly<Record<string, PackagePolicy>>;
}

/**
 * The permissive default policy used when the user ships no config: observe
 * everything, block nothing, but still flag sensitive access in the report.
 */
export const PERMISSIVE_POLICY: Policy = {
  mode: 'observe',
  default: {},
  packages: {},
};
