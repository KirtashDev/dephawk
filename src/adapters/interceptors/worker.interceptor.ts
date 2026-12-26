import type { CapabilityInterceptor, Disposable } from '../../application/ports.js';
import {
  blockedError,
  report,
  restorer,
  type RecordFn,
  loadBuiltin,
  noteSurface,
} from './support.js';

const workerThreads = loadBuiltin('node:worker_threads');

import {
  captureMonitoringEnv,
  restoreWorkerOptions,
  type MonitoringEnv,
} from './monitored-env.js';
import { settleBag, settleStrings, settleUrl, toText } from './settle.js';

export interface WorkerInterceptorOptions {
  /** Environment to snapshot monitoring from. Defaults to `process.env`. */
  readonly env?: NodeJS.ProcessEnv;
  /**
   * URL of dephawk's register entrypoint, for the
   * `node --import dephawk/register` form where the flag is on the command line
   * and never appears in `NODE_OPTIONS`.
   */
  readonly registerUrl?: string;
}

/**
 * Intercepts worker-thread creation (`new worker_threads.Worker(...)`).
 * Recorded as `process.spawn` — a worker is another way to run code the caller
 * controls, and it doubles as an *evasion vector*: work moved onto a worker
 * runs on a fresh call stack, so a package can launder a sensitive action past
 * dephawk's stack-based attribution. Gated by the same `spawn` policy as
 * `child_process`.
 *
 * The detail is the worker script path, or `<inline eval>` when the worker is
 * constructed with `{ eval: true }` (source passed as a string).
 *
 * **Monitoring is re-attached**, the same decision as
 * {@link import('./child-process.interceptor.js') child processes} and for the
 * same reason: a worker inherits `process.execArgv` and the environment, and
 * anything inherited can be declined. `new Worker(f, { execArgv: [] })` ran
 * completely unmonitored — the worker was recorded, everything it then did was
 * not — and `{ env: {} }` did the same by dropping `NODE_OPTIONS`. Both are put
 * back, and the report line says so. A caller who passes neither inherits both
 * and needs nothing.
 *
 * Implementation note: `Worker` is a class, so it is wrapped with a subclass
 * rather than the plain method patch. The decision is taken *before* `super()`
 * (no `this` is touched first), so a denied worker throws before the underlying
 * thread is ever created.
 */
export class WorkerInterceptor implements CapabilityInterceptor {
  readonly name = 'worker';
  private readonly options: WorkerInterceptorOptions;

  constructor(options: WorkerInterceptorOptions = {}) {
    this.options = options;
  }

  install(record: RecordFn): Disposable {
    const mod = workerThreads as unknown as Record<string, unknown>;
    const Original = mod['Worker'];
    if (typeof Original !== 'function') {
      return restorer([]);
    }

    const OriginalWorker = Original as unknown as {
      new (...args: unknown[]): object;
    };

    // Snapshot before any dependency has run, as the child-process interceptor
    // does: this is what dephawk was started with.
    const monitoring = captureMonitoringEnv(
      this.options.env ?? process.env,
      this.options.registerUrl,
    );

    const preload = preloadTarget(monitoring, this.options.registerUrl);

    class PatchedWorker extends OriginalWorker {
      constructor(...args: unknown[]) {
        settleWorkerArguments(args);
        const restored = reattach(args, monitoring, preload);
        const detail = describeWorker(args, restored);
        const decision = report(record, 'process.spawn', detail);
        if (!decision.allow) {
          throw blockedError(`worker thread ${detail}`, decision.reason);
        }
        super(...args);
      }
    }

    // Preserve static members (e.g. any future statics) and the visible name.
    Object.defineProperty(PatchedWorker, 'name', { value: 'Worker', configurable: true });

    define(mod, 'Worker', PatchedWorker);
    return restorer([
      () => define(mod, 'Worker', Original),
      noteSurface('node:worker_threads.Worker', () => mod['Worker'] === PatchedWorker),
    ]);
  }
}

/**
 * Guarantee monitoring in the options the worker will start with, replacing the
 * options object in `args` rather than mutating the caller's. Returns what had to
 * be put back — nothing when the caller passed no options, because then the
 * worker inherits `process.execArgv` and the parent environment, which already
 * carry monitoring. The merge itself is a pure transform in `monitored-env.ts`.
 */
function reattach(
  args: unknown[],
  monitoring: MonitoringEnv,
  preload: string | undefined,
): readonly string[] {
  if (RUNTIME === 'bun') {
    return reattachBun(args, monitoring, preload);
  }
  const options = args[1];
  // Deno refuses a worker whose options carry `--import`, in `execArgv` or in
  // a `NODE_OPTIONS` of its `env` ("Initiated Worker with invalid execArgv
  // flags"): putting monitoring back did not monitor the worker, it stopped
  // the program. Deno has no way to load anything into a worker ahead of its
  // code, so a worker on Deno is not monitored — the report line for the
  // worker itself is all there is. See docs/red-team.md.
  if (!isObject(options) || RUNTIME === 'deno') {
    return [];
  }
  const { options: patched, restored } = restoreWorkerOptions(
    options,
    monitoring,
    process.execArgv,
  );
  if (restored.length > 0) {
    args[1] = patched;
  }
  return restored;
}

const RUNTIME: 'node' | 'bun' | 'deno' =
  typeof process.versions['bun'] === 'string'
    ? 'bun'
    : typeof (globalThis as { Deno?: unknown }).Deno !== 'undefined'
      ? 'deno'
      : 'node';

/**
 * Bun ignores `execArgv` for a worker, and its `BUN_OPTIONS=--preload` reaches
 * processes, not threads: a worker on Bun ran unmonitored however it was made.
 * What Bun does have is a `preload` option on the worker itself, so dephawk's
 * register entry is added to it — always, since nothing is inherited.
 */
function reattachBun(
  args: unknown[],
  monitoring: MonitoringEnv,
  preload: string | undefined,
): readonly string[] {
  const options = isObject(args[1]) ? args[1] : {};
  const { options: patched, restored } = restoreWorkerOptions(
    options,
    monitoring,
    [],
    false,
  );
  const result: Record<string, unknown> = { ...patched };
  const names = [...restored];
  if (preload !== undefined) {
    const given = result['preload'];
    const existing =
      typeof given === 'string'
        ? [given]
        : Array.isArray(given)
          ? given.filter((entry): entry is string => typeof entry === 'string')
          : [];
    if (!existing.includes(preload)) {
      result['preload'] = [preload, ...existing];
      names.push('preload');
    }
  }
  if (names.length > 0) {
    if (args.length < 2) {
      args.length = 2;
    }
    args[1] = result;
  }
  return names;
}

/** dephawk's register entry as something a worker's `preload` accepts. */
function preloadTarget(
  monitoring: MonitoringEnv,
  registerUrl: string | undefined,
): string | undefined {
  const fromOptions = /--preload(?:=|\s+)(\S+)/.exec(
    monitoring.variables['BUN_OPTIONS'] ?? '',
  )?.[1];
  const target = registerUrl ?? fromOptions;
  if (target === undefined) {
    return undefined;
  }
  try {
    return target.startsWith('file:')
      ? loadBuiltin<{ fileURLToPath: (url: string) => string }>('node:url').fileURLToPath(
          target,
        )
      : target;
  } catch {
    return target;
  }
}

/**
 * Settle a `new Worker(file, options)` call in place. The options decide
 * whether the first argument is a file or source text, and carry the `execArgv`
 * and `env` monitoring is put back into: options that answered one way while
 * that was done and another when the worker started would start it unwatched.
 * See {@link import('./settle.js')}.
 */
function settleWorkerArguments(args: unknown[]): void {
  if (args.length > 0) {
    args[0] = settleUrl(args[0]);
  }
  const given = args[1];
  if (!isObject(given) || Array.isArray(given)) {
    return;
  }
  const options = settleBag(given) as Record<string, unknown>;
  for (const list of ['execArgv', 'argv']) {
    if (Array.isArray(options[list])) {
      options[list] = settleStrings(options[list]);
    }
  }
  const env = options['env'];
  if (isObject(env) && env !== process.env) {
    const settled = settleBag(env) as Record<string, unknown>;
    for (const name of Object.keys(settled)) {
      const value = settled[name];
      if (value !== undefined && typeof value !== 'string') {
        settled[name] = toText(value);
      }
    }
    options['env'] = settled;
  }
  args[1] = options;
}

function describeWorker(args: readonly unknown[], restored: readonly string[]): string {
  const worker = describeTarget(args);
  return restored.length === 0
    ? worker
    : `${worker} [dephawk re-attached: ${restored.join(', ')}]`;
}

function describeTarget(args: readonly unknown[]): string {
  const filename = args[0];
  const options = args[1];
  if (isObject(options) && options['eval']) {
    return '<inline eval>'; // any truthy `eval` runs the first arg as source
  }
  if (typeof filename === 'string') {
    return filename;
  }
  if (filename instanceof URL) {
    return filename.href;
  }
  return 'unknown';
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function define(target: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(target, key, {
    value,
    writable: true,
    configurable: true,
    enumerable: Object.prototype.propertyIsEnumerable.call(target, key),
  });
}
