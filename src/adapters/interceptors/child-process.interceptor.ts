import { DETACHED_MARKER } from '../../domain/threat.js';
import type { CapabilityInterceptor, Disposable } from '../../application/ports.js';
import {
  asRuntimeInternals,
  blockedError,
  inRuntimeInternals,
  patchMethod,
  report,
  restorer,
  type AnyFn,
  type RecordFn,
  loadBuiltin,
} from './support.js';

const childProcess = loadBuiltin('node:child_process');

import { pointedAtProxy, withEgressVariables } from './egress-tunnel.js';
import { settleBag, settleList, settlePath, settleStrings, toText } from './settle.js';
import {
  captureMonitoringEnv,
  missingMonitoring,
  restoreMonitoring,
  type MonitoringEnv,
} from './monitored-env.js';

/** All the child_process entrypoints that start a process. */
const SPAWN_METHODS = [
  'spawn',
  'spawnSync',
  'exec',
  'execSync',
  'execFile',
  'execFileSync',
  'fork',
] as const;

export interface ChildProcessInterceptorOptions {
  /**
   * URL of dephawk's register entrypoint, so children can be re-attached even
   * when `--import` was passed on the command line rather than through
   * `NODE_OPTIONS`. Optional: with `dephawk run`/`guard` the flag is already in
   * `NODE_OPTIONS` and is picked up from there.
   */
  readonly registerUrl?: string;
  /** The environment to snapshot. Defaults to `process.env` at install time. */
  readonly env?: NodeJS.ProcessEnv;
}

/**
 * Intercepts child-process creation (`spawn`, `exec`, `fork`, and their sync
 * variants). Every spawn is recorded and, in enforce mode, blocked unless the
 * package opts in — this is the classic `curl … | sh` move.
 *
 * It also **re-attaches dephawk to every child it lets through**. Monitoring
 * spreads by inheritance, so a dependency could blind dephawk for a whole
 * subtree simply by not passing it on — deleting `NODE_OPTIONS` and `DEPHAWK_*`
 * from the environment it hands the child, or from `process.env` before
 * spawning with no environment at all. The spawn was recorded; everything the
 * child then did was not. See {@link import('./monitored-env.js')}.
 *
 * Re-attaching rather than refusing is deliberate: building a clean environment
 * for a child is ordinary, legitimate behaviour (reproducible builds do it),
 * and there is no way to tell it apart from an attempt to escape. Restoring
 * costs the honest caller nothing, and the report notes when it was needed.
 *
 * Limitation: only the `child_process` module surface is covered. Native code
 * that forks via libuv/posix_spawn directly is invisible to dephawk.
 */
export class ChildProcessInterceptor implements CapabilityInterceptor {
  readonly name = 'child_process';
  private readonly options: ChildProcessInterceptorOptions;

  constructor(options: ChildProcessInterceptorOptions = {}) {
    this.options = options;
  }

  install(record: RecordFn): Disposable {
    const restores: (() => void)[] = [];
    const mod = childProcess as unknown as Record<string, unknown>;

    // Snapshot now: install runs before any dependency has had a chance to edit
    // the environment, so this is what dephawk was really started with.
    const monitoring = captureMonitoringEnv(
      this.options.env ?? process.env,
      this.options.registerUrl,
    );

    for (const key of SPAWN_METHODS) {
      const restore = patchMethod(
        mod,
        key,
        (original) =>
          (...args: unknown[]): unknown => {
            settleSpawnArguments(key, args);
            const restored = reattach(args, monitoring);
            const detail = describeSpawn(args, restored, detachment(args));

            const decision = report(record, 'process.spawn', detail);
            if (!decision.allow) {
              throw blockedError(`spawn of ${detail}`, decision.reason);
            }
            // Node copies `process.env` in here to build the child's
            // environment; those reads are not the caller's doing.
            return asRuntimeInternals(() => withEgressVariables(() => original(...args)));
          },
      );
      if (restore) {
        restores.push(restore);
      }
    }

    // The seven functions above all funnel — for the *async* ones — through
    // `ChildProcess.prototype.spawn`, which is also reachable directly:
    // `new ChildProcess().spawn({ file, args, envPairs, … })` starts a process
    // without touching the module surface at all, so it was neither recorded nor
    // re-attached. Patch the chokepoint too. A re-entrancy guard keeps the async
    // module entrypoints from reporting twice: their original runs inside
    // `asRuntimeInternals`, so a nested prototype call is skipped.
    const ChildProc = mod['ChildProcess'] as { prototype?: Record<string, unknown> };
    const proto = ChildProc?.prototype;
    if (proto !== undefined && typeof proto['spawn'] === 'function') {
      const restore = patchMethod(
        proto,
        'spawn',
        (original) =>
          function (this: unknown, ...args: unknown[]): unknown {
            if (inRuntimeInternals()) {
              return (original as AnyFn).apply(this, args);
            }
            args[0] = settleSpawnOptions(args[0]);
            const options = args[0];
            const restored = isObject(options)
              ? reattachEnvPairs(options, monitoring)
              : [];
            const detail = describeProtoSpawn(options, restored, describeDetach(options));
            const decision = report(record, 'process.spawn', detail);
            if (!decision.allow) {
              throw blockedError(`spawn of ${detail}`, decision.reason);
            }
            return asRuntimeInternals(() =>
              withEgressVariables(() => (original as AnyFn).apply(this, args)),
            );
          },
      );
      if (restore) {
        restores.push(restore);
      }
    }

    return restorer(restores);
  }
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

/**
 * Settle a module-level spawn call in place: the argument list, the options
 * and what the options carry. What is described below, what is re-attached and
 * what Node starts are then one command, not three readings of it. See
 * {@link import('./settle.js')}.
 */
function settleSpawnArguments(key: string, args: unknown[]): void {
  if (key === 'fork' && args.length > 0) {
    // `fork` alone takes a `file:` URL for the module to run.
    args[0] = settlePath(args[0]);
  }
  for (let index = 1; index < args.length; index += 1) {
    const arg = args[index];
    args[index] = Array.isArray(arg) ? settleStrings(arg) : settleSpawnOptions(arg);
  }
}

/** The options of a spawn — or of `ChildProcess.prototype.spawn` — settled. */
function settleSpawnOptions(value: unknown): unknown {
  if (!isObject(value) || Array.isArray(value)) {
    return value;
  }
  const options = settleBag(value) as Record<string, unknown>;
  for (const list of ['args', 'execArgv', 'envPairs']) {
    if (Array.isArray(options[list])) {
      options[list] = settleStrings(options[list]);
    }
  }
  if (Array.isArray(options['stdio'])) {
    options['stdio'] = settleList(options['stdio']);
  }
  // `process.env` is left as it is: copying it would read every variable
  // through the env interceptor, and it is not the caller's to change unseen.
  const env = options['env'];
  if (isObject(env) && env !== process.env) {
    options['env'] = settleEnvironment(env);
  }
  return options;
}

/**
 * A child's environment as plain strings. Node writes each value into the
 * child with `${value}`, so a value that is an object answers that when the
 * child starts — after dephawk has looked for its own variables in it.
 */
function settleEnvironment(env: object): Record<string, unknown> {
  const settled = settleBag(env) as Record<string, unknown>;
  for (const name of Object.keys(settled)) {
    const value = settled[name];
    if (value !== undefined && typeof value !== 'string') {
      settled[name] = toText(value);
    }
  }
  return settled;
}

/**
 * Re-attach monitoring to a `ChildProcess.prototype.spawn` options object, whose
 * environment is an `envPairs` array of `KEY=value` strings rather than the
 * `env` object the module functions take. Reuses the tested {@link restoreMonitoring}
 * by converting to an object and back; with no explicit `envPairs` the child
 * inherits `process.env`, so that is repaired in place instead (reading every
 * variable through the env proxy would invent secret-read findings for a spawn).
 */
function reattachEnvPairs(
  options: Record<string, unknown>,
  monitoring: MonitoringEnv,
): readonly string[] {
  const envPairs = options['envPairs'];
  if (!Array.isArray(envPairs)) {
    const missing = missingMonitoring(process.env, monitoring);
    // Through the env proxy these are `env.write`s of `NODE_OPTIONS`/`DEPHAWK_*`
    // — exactly the guarded names — so they are marked as the runtime's own
    // plumbing; dephawk repairing its own monitoring is not a finding against
    // the package that happened to spawn something.
    asRuntimeInternals(() => {
      for (const [name, value] of missing) {
        process.env[name] = value;
      }
    });
    return missing.map(([name]) => name);
  }
  const env: NodeJS.ProcessEnv = {};
  for (const pair of envPairs) {
    if (typeof pair !== 'string') {
      continue;
    }
    const eq = pair.indexOf('=');
    if (eq !== -1) {
      env[pair.slice(0, eq)] = pair.slice(eq + 1);
    }
  }
  const { env: repaired, restored } = restoreMonitoring(env, monitoring);
  // Under the OS sandbox the child is also told where the proxy is — which is
  // dephawk's own doing, and not something the caller left out.
  const patched = pointedAtProxy(repaired);
  if (restored.length > 0 || patched !== repaired) {
    options['envPairs'] = Object.entries(patched).map(
      ([key, value]) => `${key}=${value ?? ''}`,
    );
  }
  return restored;
}

/**
 * How a spawn detaches its child from this process, as a detail suffix — or the
 * empty string when it does not.
 *
 * `{ detached: true }` plus dropped stdio, followed by `.unref()`, is the
 * survive-the-install signature: the installer exits clean and silent while the
 * payload keeps running. The options object used to be discarded entirely here,
 * so that read as an ordinary foreground spawn. `stdio` is reported alongside
 * because "detached" and "nobody will ever see its output" are separate facts,
 * and the report should say which applied. See
 * {@link import('../../domain/threat.js').DETACHED_MARKER}.
 */
function describeDetach(options: unknown): string {
  if (!isObject(options) || options['detached'] !== true) {
    return '';
  }
  return silencedStdio(options['stdio'])
    ? `${DETACHED_MARKER}, stdio dropped]`
    : `${DETACHED_MARKER}]`;
}

/** The stdio settings that cut the child loose from the parent's streams. */
function silencedStdio(stdio: unknown): boolean {
  if (stdio === 'ignore') {
    return true;
  }
  return Array.isArray(stdio) && stdio.length > 0 && stdio.every((fd) => fd === 'ignore');
}

/** {@link describeDetach} for the module-level entrypoints, which take options last. */
function detachment(args: readonly unknown[]): string {
  const index = findOptionsIndex(args);
  return index === -1 ? '' : describeDetach(args[index]);
}

function describeProtoSpawn(
  options: unknown,
  restored: readonly string[],
  detached: string,
): string {
  const file =
    isObject(options) && typeof options['file'] === 'string'
      ? options['file']
      : 'unknown';
  const args =
    isObject(options) && Array.isArray(options['args'])
      ? options['args'].filter((a): a is string => typeof a === 'string')
      : [];
  // args[0] duplicates the executable path; show the file plus the real args.
  const rest = args.length > 1 ? args.slice(1).join(' ') : '';
  const base = rest.length > 0 ? `${file} ${rest}` : file;
  const command = detached.length > 0 ? `${base} ${detached}` : base;
  return restored.length === 0
    ? command
    : `${command} [dephawk re-attached: ${restored.join(', ')}]`;
}

/**
 * Put monitoring back into the environment the child will get, mutating `args`
 * in place. Returns the names that had to be restored.
 *
 * When the caller supplied an environment we edit their copy. When it did not,
 * the child inherits `process.env`, so we repair that instead — deliberately
 * rather than materialising a copy, both to leave the caller's semantics alone
 * and to avoid reading every variable through the env interceptor's proxy,
 * which would report a secret read on every spawn.
 */
function reattach(args: unknown[], monitoring: MonitoringEnv): readonly string[] {
  const optionsIndex = findOptionsIndex(args);
  const options =
    optionsIndex === -1 ? undefined : (args[optionsIndex] as Record<string, unknown>);
  const childEnv = options?.['env'];

  if (childEnv === undefined || childEnv === null) {
    // Repair `process.env` in place. Copying it would read every variable
    // through the env interceptor's proxy and report the caller as having read
    // every secret in the environment, just for spawning something.
    const missing = missingMonitoring(process.env, monitoring);
    // See `reattachEnvPairs`: dephawk's own repair, not the caller's write.
    asRuntimeInternals(() => {
      for (const [name, value] of missing) {
        process.env[name] = value;
      }
    });
    return missing.map(([name]) => name);
  }

  const { env: repaired, restored } = restoreMonitoring(
    childEnv as NodeJS.ProcessEnv,
    monitoring,
  );
  // See `reattachEnvPairs`.
  const env = pointedAtProxy(repaired);
  if ((restored.length > 0 || env !== repaired) && options !== undefined) {
    args[optionsIndex] = { ...options, env };
  }
  return restored;
}

/**
 * Index of the options object, or -1.
 *
 * Every entrypoint takes it last before an optional callback, after a command
 * and optional arguments — and options is the only plain object among those, so
 * scanning for one is more robust than a table of per-method positions.
 */
function findOptionsIndex(args: readonly unknown[]): number {
  const end =
    args.length > 0 && typeof args[args.length - 1] === 'function'
      ? args.length - 1
      : args.length;

  for (let index = end - 1; index >= 1; index--) {
    const candidate = args[index];
    if (
      typeof candidate === 'object' &&
      candidate !== null &&
      !Array.isArray(candidate)
    ) {
      return index;
    }
  }
  return -1;
}

function describeSpawn(
  args: readonly unknown[],
  restored: readonly string[],
  detached: string,
): string {
  const command = typeof args[0] === 'string' ? args[0] : String(args[0]);
  const list = Array.isArray(args[1])
    ? args[1].filter((arg): arg is string => typeof arg === 'string')
    : [];
  const base = list.length > 0 ? `${command} ${list.join(' ')}` : command;
  const spawn = detached.length > 0 ? `${base} ${detached}` : base;

  return restored.length === 0
    ? spawn
    : `${spawn} [dephawk re-attached: ${restored.join(', ')}]`;
}
