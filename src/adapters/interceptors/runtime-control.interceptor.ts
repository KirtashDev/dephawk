import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { CapabilityInterceptor, Disposable } from '../../application/ports.js';
import type { Capability } from '../../domain/capability.js';
import { pointedAtProxy, withEgressVariables } from './egress-tunnel.js';
import { FsInterceptor, type FsInterceptorOptions } from './fs.interceptor.js';
import {
  captureMonitoringEnv,
  missingMonitoring,
  restoreMonitoring,
  type MonitoringEnv,
} from './monitored-env.js';
import {
  asRuntimeInternals,
  blockedError,
  loadBuiltin,
  noteSurface,
  patchMethod,
  report,
  restorer,
  type AnyFn,
  type RecordFn,
} from './support.js';

/** What the runtime-control interceptor can be told. */
export interface RuntimeControlOptions extends FsInterceptorOptions {
  /** `register.js`'s URL, so a process image replaced by `execve` keeps monitoring. */
  readonly registerUrl?: string;
  /** The environment dephawk was started with; defaults to `process.env`. */
  readonly env?: NodeJS.ProcessEnv;
}

/**
 * What has to happen before the process ends without an `exit` event.
 *
 * `process.reallyExit()`, `process.abort()`, `process.execve()` and a signal
 * nobody listens for all end this process without running one exit listener —
 * and in standalone mode the report *is* an exit listener. So whoever owns the
 * report leaves its flush here, and each of those doors runs it on the way out.
 */
const lastWords: (() => void)[] = [];

/** Run `flush` before any exit that skips the `exit` event. Returns its removal. */
export function beforeAbruptExit(flush: () => void): () => void {
  lastWords.push(flush);
  return () => {
    const index = lastWords.indexOf(flush);
    if (index !== -1) {
      lastWords.splice(index, 1);
    }
  };
}

function sayLastWords(): void {
  for (const flush of [...lastWords]) {
    try {
      flush();
    } catch {
      /* a report that cannot be written must not keep the process alive */
    }
  }
}

/**
 * Signals whose default action does not end the process: ignored, or — a
 * terminal's Ctrl-Z — stopped, to be continued later.
 */
const HARMLESS_BY_DEFAULT: ReadonlySet<string> = new Set([
  'SIGSTOP',
  'SIGTSTP',
  'SIGTTIN',
  'SIGTTOU',
  'SIGCHLD',
  'SIGCONT',
  'SIGURG',
  'SIGWINCH',
  'SIGINFO',
  'SIGIO',
]);

/** `bun:ffi` exports that bind native code. */
const FFI_BINDERS = ['dlopen', 'linkSymbols', 'CFunction', 'cfunction', 'cc'] as const;
/** `bun:ffi` exports that read memory at an address the caller chooses. */
const FFI_READERS = ['toArrayBuffer', 'toBuffer'] as const;

/**
 * Intercepts the ways a package acts on the process itself, rather than through
 * it — each of which reaches something another interceptor guards without
 * touching what that interceptor patched:
 *
 * - **`process.execve()`** replaces this process with another program. No
 *   `child_process` call is made, so it was neither recorded nor re-attached:
 *   the new image ran unmonitored. Recorded as `process.spawn`, monitoring
 *   restored in the environment it is given.
 * - **`process.kill()`** aimed at another process is what the `kill` command
 *   does, and is recorded as that spawn. Aimed at a Node process with
 *   `SIGUSR1` — or `process._debugProcess()` — it opens that process's
 *   inspector, which is `code.eval` by another door (see the
 *   {@link import('./inspector.interceptor.js').InspectorInterceptor}).
 * - **`v8.setFlagsFromString()`** changes how every later script is compiled:
 *   `--allow-natives-syntax` hands the next `require` V8's internal runtime
 *   functions. Recorded as `code.eval`.
 * - **`new WASI({ preopens })`** gives a WebAssembly module the directories it
 *   names through native code; no `fs` call is ever made. Recorded as
 *   `process.native`, which is what it is.
 * - **`process.loadEnvFile()`** reads a file natively and spills it into the
 *   environment. Any `KEY=value` file parses — an `.npmrc` does. Judged as the
 *   `fs.read` it is.
 * - **`bun:ffi`** binds and calls any symbol in any library, and reads memory
 *   at any address. Binding is `process.native`; raw reads are
 *   `process.memory`.
 *
 * It also makes sure the report is written before an exit that would skip it:
 * see {@link beforeAbruptExit}.
 */
export class RuntimeControlInterceptor implements CapabilityInterceptor {
  readonly name = 'runtime';
  private readonly options: RuntimeControlOptions;

  constructor(options: RuntimeControlOptions = {}) {
    this.options = options;
  }

  install(record: RecordFn): Disposable {
    const restores: (() => void)[] = [];
    const proc = process as unknown as Record<string, unknown>;
    const monitoring = captureMonitoringEnv(
      this.options.env ?? process.env,
      this.options.registerUrl,
    );
    const judge = (capability: Capability, detail: string, what: string): void => {
      const decision = report(record, capability, detail);
      if (!decision.allow) {
        throw blockedError(what, decision.reason);
      }
    };
    const patch = (
      target: Record<string, unknown>,
      key: string,
      wrap: (original: AnyFn) => AnyFn,
    ): void => {
      const restore = patchMethod(target, key, wrap);
      if (restore) {
        restores.push(restore);
      }
    };

    patch(
      proc,
      'execve',
      (original) =>
        function (this: unknown, ...args: unknown[]): unknown {
          const restored = reattachImage(args, monitoring);
          const detail = describeImage(args, restored);
          judge('process.spawn', detail, `replacing this process with ${detail}`);
          sayLastWords();
          return asRuntimeInternals(() =>
            withEgressVariables(() => original.apply(this, args)),
          );
        },
    );

    patch(
      proc,
      'kill',
      (original) =>
        function (this: unknown, ...args: unknown[]): unknown {
          const pid = Number(args[0]);
          const signal = signalName(args[1]);
          if (signal === null || !Number.isInteger(pid)) {
            // Signal 0 only asks whether the process exists; anything else
            // malformed is for the runtime to reject.
            return original.apply(this, args);
          }
          const self = pid === process.pid;
          if (signal === 'SIGUSR1' && NODE) {
            const detail = `inspector via SIGUSR1 (${self ? 'this process' : 'another process'})`;
            judge('code.eval', detail, 'opening an inspector by signal');
          } else if (!self) {
            const detail = `kill -${signal} ${describeTarget(pid)}`;
            judge('process.spawn', detail, `signalling ${describeTarget(pid)}`);
          } else if (isFatalHere(signal)) {
            sayLastWords();
          }
          return original.apply(this, args);
        },
    );

    patch(
      proc,
      '_debugProcess',
      (original) =>
        function (this: unknown, ...args: unknown[]): unknown {
          const self = Number(args[0]) === process.pid;
          judge(
            'code.eval',
            `inspector via process._debugProcess (${self ? 'this process' : 'another process'})`,
            'opening an inspector in a running process',
          );
          return original.apply(this, args);
        },
    );

    for (const key of ['reallyExit', 'abort']) {
      patch(
        proc,
        key,
        (original) =>
          function (this: unknown, ...args: unknown[]): unknown {
            sayLastWords();
            return original.apply(this, args);
          },
      );
    }

    patch(
      loadBuiltin<Record<string, unknown>>('node:v8'),
      'setFlagsFromString',
      (original) =>
        function (this: unknown, ...args: unknown[]): unknown {
          const flags = typeof args[0] === 'string' ? args[0].trim().slice(0, 120) : '';
          judge(
            'code.eval',
            `v8.setFlagsFromString(${flags})`,
            `changing V8 flags to ${flags}`,
          );
          return original.apply(this, args);
        },
    );

    const fs = new FsInterceptor(this.options);
    patch(
      proc,
      'loadEnvFile',
      (original) =>
        function (this: unknown, ...args: unknown[]): unknown {
          const path = pathOf(args[0] ?? '.env');
          if (path !== null) {
            fs.checkPath(record, 'fs.read', path);
          }
          // The variables it sets are written natively; reading the file is
          // the event, and it has just been judged.
          return asRuntimeInternals(() => original.apply(this, args));
        },
    );

    this.guardWasi(judge, restores);
    this.guardFfi(judge, restores);

    return restorer(restores);
  }

  /** Replace `node:wasi`'s `WASI` with a constructor that reports what it preopens. */
  private guardWasi(
    judge: (capability: Capability, detail: string, what: string) => void,
    restores: (() => void)[],
  ): void {
    const wasi = loadQuietly('node:wasi', 'WASI');
    const Original = wasi?.['WASI'];
    if (wasi === null || typeof Original !== 'function') {
      return;
    }
    const Watched: unknown = new Proxy(Original, {
      construct(target, args: unknown[], newTarget): object {
        const preopens = preopened(args[0]);
        // With nothing preopened a WASI module has a clock and random numbers:
        // there is nothing to report.
        if (preopens.length > 0) {
          const detail = `node:wasi preopens ${preopens.join(', ')}`;
          judge('process.native', detail, `giving WebAssembly ${preopens.join(', ')}`);
        }
        return Reflect.construct(target, args, newTarget) as object;
      },
    });
    try {
      wasi['WASI'] = Watched;
    } catch {
      return;
    }
    restores.push(noteSurface('wasi.WASI', () => wasi['WASI'] === Watched));
    restores.push(() => {
      wasi['WASI'] = Original;
    });
  }

  /** Bun's FFI: the module, and the copy of it on the `Bun` global. */
  private guardFfi(
    judge: (capability: Capability, detail: string, what: string) => void,
    restores: (() => void)[],
  ): void {
    const bun = (globalThis as { Bun?: Record<string, unknown> }).Bun;
    if (bun === undefined || bun === null) {
      return;
    }
    const surfaces: [string, unknown][] = [['Bun.FFI', bun['FFI']]];
    try {
      surfaces.push(['bun:ffi', loadBuiltin<Record<string, unknown>>('bun:ffi')]);
    } catch {
      /* a Bun without FFI has nothing to guard */
    }
    const assign = (
      owner: Record<string, unknown>,
      label: string,
      key: string,
      wrap: (original: AnyFn) => unknown,
    ): void => {
      const original = owner[key];
      if (typeof original !== 'function') {
        return;
      }
      try {
        const wrapped = wrap(original as AnyFn);
        owner[key] = wrapped;
        restores.push(noteSurface(`${label}.${key}`, () => owner[key] === wrapped));
        restores.push(() => {
          owner[key] = original;
        });
      } catch {
        /* read-only in this Bun build */
      }
    };

    const guarded = new Set<object>();
    for (const [label, surface] of surfaces) {
      if (typeof surface !== 'object' || surface === null || guarded.has(surface)) {
        continue;
      }
      guarded.add(surface);
      const ffi = surface as Record<string, unknown>;
      for (const key of FFI_BINDERS) {
        assign(
          ffi,
          label,
          key,
          (original) =>
            function (this: unknown, ...args: unknown[]): unknown {
              const library =
                key === 'dlopen' && typeof args[0] === 'string' ? ` ${args[0]}` : '';
              const detail = `bun:ffi ${key}${library}`;
              judge('process.native', detail, `binding native code through ${detail}`);
              return Reflect.apply(original, this, args);
            },
        );
      }
      const readAt = (name: string, original: AnyFn): AnyFn =>
        function (this: unknown, ...args: unknown[]): unknown {
          judge('process.memory', `bun:ffi ${name}`, 'reading memory at a raw address');
          return Reflect.apply(original, this, args);
        };
      for (const key of FFI_READERS) {
        assign(ffi, label, key, (original) => readAt(key, original));
      }
      assign(
        ffi,
        label,
        'CString',
        (original) =>
          new Proxy(original, {
            construct(target, args: unknown[], newTarget): object {
              judge(
                'process.memory',
                'bun:ffi CString',
                'reading memory at a raw address',
              );
              return Reflect.construct(target, args, newTarget) as object;
            },
          }),
      );
      // One object, shared by the module and the global: wrapped once.
      const read = ffi['read'];
      if (typeof read === 'object' && read !== null && !guarded.has(read)) {
        guarded.add(read);
        for (const key of Object.keys(read)) {
          assign(read as Record<string, unknown>, `${label}.read`, key, (original) =>
            readAt('read', original),
          );
        }
      }
    }
  }
}

const NODE =
  process.release?.name === 'node' &&
  typeof (process.versions as { bun?: string }).bun !== 'string' &&
  typeof (globalThis as { Deno?: unknown }).Deno === 'undefined';

/**
 * `process.execve(file, args, env)`: make sure the image it starts is still
 * monitored. An omitted `env` means "this process's", which is repaired in
 * place; an explicit one is replaced by a repaired copy.
 */
function reattachImage(args: unknown[], monitoring: MonitoringEnv): readonly string[] {
  const env = args[2];
  if (typeof env !== 'object' || env === null) {
    const missing = missingMonitoring(process.env, monitoring);
    // dephawk repairing its own monitoring is not a finding against whoever
    // happened to call `execve`.
    asRuntimeInternals(() => {
      for (const [name, value] of missing) {
        process.env[name] = value;
      }
    });
    return missing.map(([name]) => name);
  }
  const { env: repaired, restored } = restoreMonitoring(
    env as NodeJS.ProcessEnv,
    monitoring,
  );
  const patched = pointedAtProxy(repaired);
  if (restored.length > 0 || patched !== repaired) {
    if (args.length < 2) {
      args[1] = [];
    }
    args[2] = patched;
  }
  return restored;
}

/** The program an `execve` starts, described the way a spawn of it would be. */
function describeImage(args: readonly unknown[], restored: readonly string[]): string {
  const file = typeof args[0] === 'string' ? args[0] : String(args[0]);
  // `args[0]` of the list is the program's own name by convention, not an argument.
  const list = Array.isArray(args[1])
    ? args[1].slice(1).filter((arg): arg is string => typeof arg === 'string')
    : [];
  const base = list.length > 0 ? `${file} ${list.join(' ')}` : file;
  const note =
    restored.length > 0 ? ` [dephawk re-attached: ${restored.join(', ')}]` : '';
  // Named first: a long path must not push it off the end of a report row.
  return `execve ${base}${note}`;
}

/** A signal as its name, or null for signal 0 and anything that is not a signal. */
function signalName(signal: unknown): string | null {
  if (signal === undefined) {
    return 'SIGTERM';
  }
  if (typeof signal === 'string') {
    return signal === '' ? null : signal;
  }
  if (typeof signal !== 'number' || signal === 0) {
    return null;
  }
  for (const [name, value] of Object.entries(SIGNALS)) {
    if (value === signal) {
      return name;
    }
  }
  return `signal ${signal}`;
}

const SIGNALS: Readonly<Record<string, number>> =
  loadBuiltin<{ constants?: { signals?: Record<string, number> } }>('node:os').constants
    ?.signals ?? {};

/**
 * Who a signal is for, without the process id: the id differs on every run, and
 * a detail that changes every run is new behaviour to every baseline.
 */
function describeTarget(pid: number): string {
  if (pid === -1) {
    return '(every process)';
  }
  if (pid === 0) {
    return '(own process group)';
  }
  if (pid < 0) {
    return '(a process group)';
  }
  return pid === process.ppid ? '(parent process)' : '(another process)';
}

/** Whether sending `signal` to this process ends it with no `exit` event. */
function isFatalHere(signal: string): boolean {
  if (HARMLESS_BY_DEFAULT.has(signal)) {
    return false;
  }
  try {
    return process.listenerCount(signal) === 0;
  } catch {
    return true;
  }
}

/** The real directories a `WASI` options object hands to its module. */
function preopened(options: unknown): string[] {
  if (typeof options !== 'object' || options === null) {
    return [];
  }
  try {
    const preopens = (options as { preopens?: unknown }).preopens;
    if (typeof preopens !== 'object' || preopens === null) {
      return [];
    }
    return Object.values(preopens)
      .filter((path): path is string => typeof path === 'string')
      .map((path) => resolve(path));
  } catch {
    return [];
  }
}

/** A filesystem path from what `process.loadEnvFile` accepts, or null. */
function pathOf(target: unknown): string | null {
  try {
    if (typeof target === 'string') {
      return resolve(target);
    }
    if (target instanceof URL) {
      return target.protocol === 'file:' ? resolve(fileURLToPath(target)) : null;
    }
    if (target instanceof Uint8Array) {
      return resolve(Buffer.from(target).toString('utf8'));
    }
  } catch {
    /* not a path; the runtime will say so */
  }
  return null;
}

/**
 * Load a built-in that warns it is experimental, without the warning: dephawk
 * loading it is not the user choosing to use it. Null where it does not exist.
 */
function loadQuietly(id: string, mention: string): Record<string, unknown> | null {
  const saved = process.emitWarning;
  try {
    process.emitWarning = ((warning: unknown, ...rest: unknown[]): void => {
      if (String(warning).includes(mention)) {
        return;
      }
      (saved as (w: unknown, ...r: unknown[]) => void)(warning, ...rest);
    }) as typeof process.emitWarning;
    return loadBuiltin<Record<string, unknown>>(id);
  } catch {
    return null;
  } finally {
    process.emitWarning = saved;
  }
}
