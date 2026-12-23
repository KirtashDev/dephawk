import type { Decision, InterceptedCall, SurfaceState } from '../../application/ports.js';
import type { Capability } from '../../domain/capability.js';
import { redactSecrets } from '../../domain/redact.js';

/**
 * `createRequire`, obtained through `process.getBuiltinModule` rather than
 * `import { createRequire } from 'node:module'`.
 *
 * The import form would build the `node:module` ESM facade here, snapshotting
 * that module's named exports — `module.register` among them — to their
 * originals before the module-loader interceptor patches them, which would let a
 * dependency install an ES-module source-rewriting hook with
 * `import { register } from 'node:module'`. `getBuiltinModule` returns the
 * module without creating the facade (verified on Node 20 and 22), so the facade
 * is built later, by the application or a dependency, after the patch. It is the
 * same reasoning as {@link loadBuiltin} — this is simply the one built-in
 * dephawk needs before `loadBuiltin` itself exists.
 */
const getBuiltinModule = (
  process as unknown as {
    getBuiltinModule?: (id: string) => { createRequire(url: string): NodeRequire };
  }
).getBuiltinModule;
const nodeRequire = getBuiltinModule!('node:module').createRequire(import.meta.url);

/** Loads dephawk makes for itself, which must come back as the real module. */
let ownLoads = 0;

/**
 * Load a built-in module through `require`, not `import`, and this is
 * load-bearing rather than a style choice.
 *
 * `import fs from 'node:fs'` builds the module's ESM facade, whose **named**
 * exports (`import { readFileSync } from 'node:fs'`) are bound to the functions
 * that exist at the moment the facade is first created — a snapshot, not a live
 * view. If dephawk creates that facade (by importing the built-in) before it
 * patches, the snapshot captures the *original* functions, and a dependency
 * written as ESM sails straight past every interceptor with
 * `import { readFileSync } from 'node:fs'`. Reproduced: an ESM dependency read a
 * secret under `--enforce` with a deny-by-default policy, invisible in the
 * report.
 *
 * `require` returns the module object *without* creating the facade. So every
 * interceptor takes its built-in this way, patches it, and only then — when the
 * application or a dependency first does `import … from 'node:fs'` — is the
 * facade built, snapshotting the functions dephawk has already replaced.
 */
export function loadBuiltin<T = unknown>(id: string): T {
  ownLoads += 1;
  let loaded: T;
  try {
    loaded = nodeRequire(id) as T;
  } finally {
    ownLoads -= 1;
  }
  if ((typeof loaded === 'object' && loaded !== null) || typeof loaded === 'function') {
    builtinNames.set(loaded as object, id);
  }
  return loaded;
}

/**
 * Every built-in dephawk has loaded, by module object — so a patched member can
 * be named (`node:fs.readFileSync`) from nothing but the object it sits on. See
 * {@link surfaceLabel}.
 */
const builtinNames = new Map<object, string>();

/** The record callback interceptors are wired to. */
export type RecordFn = (call: InterceptedCall) => Decision;

/**
 * Frame budget used while capturing a stack for attribution. Generous, because
 * the attributor scans every frame for the first `node_modules/<pkg>` owner —
 * truncating the stack could drop the culprit and misread the call as the
 * application's. Restored immediately after each capture.
 */
const STACK_CAPTURE_LIMIT = 100;

/**
 * The genuine `Error` constructor and `Error.captureStackTrace`, taken once at
 * module load.
 *
 * Everything about attribution rests on the stack being the real one, and both
 * of these are writable globals. `register.js` runs before any dependency is
 * loaded, so what we grab here is V8's own — reading them live at capture time
 * would let a dependency swap in a function that returns whatever stack it
 * likes. That is not hypothetical: replacing `Error.captureStackTrace` with one
 * that writes a frame naming an application file makes the call read as *your*
 * code, which the policy engine allows unconditionally. Reproduced reading a
 * real secret under `--enforce` with a deny-by-default policy.
 *
 * The same reasoning covers the `prepareStackTrace`/`stackTraceLimit` overrides
 * below: they are set on this captured constructor rather than on the live
 * `Error` global, so swapping the global out does not move the knobs we set.
 */
const NativeError = Error;
const nativeCaptureStackTrace = Error.captureStackTrace;

/**
 * dephawk's own `Error.prepareStackTrace`, installed only for the duration of a
 * capture. Two jobs:
 *
 * 1. It replaces whatever formatter a dependency may have set, so a forged one
 *    cannot run while we capture (the same reason we used to force `undefined`).
 * 2. It marks every **eval-defined** frame with the sentinel location
 *    {@link EVAL_FRAME}, discarding the file name and eval origin V8 reports for
 *    it. A `//# sourceURL=/app/x.js` comment inside evaluated source forges
 *    *both* `getFileName()` and `getEvalOrigin()`, so a dependency could define a
 *    function in `eval("//# sourceURL=/app/x.js\n…")` and have every later call
 *    to it read as first-party application code, unconditionally allowed under
 *    `--enforce`. `isEval()` cannot be forged, so the attributor is told the
 *    frame is dynamically-generated code and refuses it application trust (see
 *    the `eval` frame kind in the stack attributor).
 *
 * Defensive throughout: any failure falls back to the frame's own default
 * string, and the whole thing to `'Error'` — a formatter that throws would break
 * every capture.
 */
export const EVAL_FRAME = '[eval]';

function elisionProbeInner(): string {
  const holder: { stack?: unknown } = {};
  const capture = nativeCaptureStackTrace as ((target: object) => void) | undefined;
  if (typeof capture === 'function') {
    capture(holder);
  }
  return typeof holder.stack === 'string' ? holder.stack : '';
}

function elisionProbeOuter(): string {
  // A call in tail position, on purpose: the probe asks whether the engine
  // removes this frame for it.
  return elisionProbeInner();
}

/**
 * True when this engine drops the caller's frame on a tail call — JavaScriptCore
 * (Bun) implements ES2015 proper tail calls, V8 (Node, Deno) does not.
 *
 * On such an engine the stack is not a record of who called whom: a dependency
 * whose function ends in `return fs.readFileSync(key)` is simply absent from it,
 * and the nearest surviving frame — often the *application* that called into
 * the dependency — is what attribution would see. The application is trusted
 * unconditionally under `--enforce`, so that is a bypass, not a cosmetic gap.
 *
 * Measured once at load, before any dependency runs. `dephawk run`/`guard`
 * start Bun with `BUN_JSC_useTailCalls=false`, which makes this false and
 * attribution exact; a bare `bun --preload dephawk/register` leaves it true.
 */
export const FRAMES_ELIDED: boolean = (() => {
  try {
    const stack = elisionProbeOuter();
    return stack.includes('elisionProbeInner') && !stack.includes('elisionProbeOuter');
  } catch {
    return false;
  }
})();

/**
 * The exact string {@link formatStack} last produced. A capture is trusted only
 * when the stack it returned *is* this string — proof that dephawk's formatter
 * really ran, whatever the property read back says.
 */
let lastFormatted: string | undefined;

function formatStack(_error: unknown, frames: readonly NodeJS.CallSite[]): string {
  let out = 'Error';
  try {
    for (const frame of frames) {
      if (isAwaiter(frame)) {
        continue;
      }
      if (isQueueDrain(frame)) {
        break;
      }
      out += `\n    at ${formatFrame(frame)}`;
    }
  } catch {
    out = 'Error';
  }
  lastFormatted = out;
  return out;
}

/**
 * Whether a frame is one of V8's *async* frames: a function that is not
 * running, but is waiting on the promise whose reaction is.
 *
 * Such a frame says who will receive the result, not who made the call — and
 * the two are different parties exactly when it matters. An application that
 * writes `await dep.load()` is on the async stack of every promise reaction
 * `dep` arranges; so `Promise.resolve(path).then(fs.readFileSync.bind(fs))`,
 * which has no synchronous frame of the dependency's at all, used to read as
 * the application's own call and was allowed under `--enforce`. Awaiting a
 * dependency is not vouching for it.
 *
 * Dropped, the stack is what is actually executing; where that is nothing,
 * the call is `unknown` and the scheduling context (where `.then` was called)
 * names the author instead.
 */
function isAwaiter(frame: NodeJS.CallSite): boolean {
  try {
    const site = frame as NodeJS.CallSite & {
      isAsync?: () => boolean;
      isPromiseAll?: () => boolean;
    };
    return site.isAsync?.() === true || site.isPromiseAll?.() === true;
  } catch {
    return false;
  }
}

/**
 * Whether a frame is the runtime draining its queue of ticks and promise
 * reactions — the bottom of a task, below which nothing is a caller.
 *
 * On Node that frame is the last one anyway. Deno drains the queue from
 * wherever it happens to be: at the end of loading a CommonJS module the
 * frames *under* the drain are the module loader and the application file that
 * was being loaded, so every promise reaction a dependency had queued ran with
 * the application on its stack, and was attributed to it.
 */
function isQueueDrain(frame: NodeJS.CallSite): boolean {
  try {
    if (frame.getFunctionName() !== 'processTicksAndRejections') {
      return false;
    }
    const file = frame.getFileName() ?? '';
    return file.startsWith('ext:core/') || file.startsWith('node:internal/process/');
  } catch {
    return false;
  }
}

/**
 * JavaScriptCore (Bun) does not read `Error.prepareStackTrace` when it formats a
 * stack. It caches the formatter when the property is *assigned*, through a
 * native hook; `Object.defineProperty` and `delete` bypass the hook — the
 * property changes, the cached formatter does not, and the hook stays detached
 * from then on. On Bun, a dependency's `Error.prepareStackTrace = forge` was
 * therefore still the formatter in force after dephawk's `defineProperty`, and
 * every capture returned its forged application frame.
 *
 * Here the formatter is installed and restored by plain assignment — the only
 * write JSC honours — and only over a plain writable data property, so no
 * planted setter ever sees `formatStack`.
 */
const FORMATTER_SET_BY_ASSIGNMENT = typeof process.versions['bun'] === 'string';

function formatFrame(frame: NodeJS.CallSite): string {
  try {
    const name = frame.getFunctionName() ?? frame.getMethodName() ?? '';
    if (frame.isEval()) {
      // Its reported location is attacker-controllable via `//# sourceURL`; the
      // only trustworthy fact is that it is eval-defined.
      return name.length > 0 ? `${name} (${EVAL_FRAME})` : EVAL_FRAME;
    }
    const file = frame.getFileName() ?? (frame.isNative() ? 'native' : '<anonymous>');
    const location = `${file}:${frame.getLineNumber() ?? 0}:${frame.getColumnNumber() ?? 0}`;
    return name.length > 0 ? `${name} (${location})` : location;
  } catch {
    try {
      return String(frame);
    } catch {
      return '<frame>';
    }
  }
}

/**
 * Capture a stack string with dephawk's own formatter forcibly in control.
 *
 * The formatter is installed with `Object.defineProperty` — a *data* descriptor,
 * not a plain assignment. Assignment (`Error.prepareStackTrace = formatStack`)
 * invokes any setter a dependency planted, and an accessor with a no-op setter
 * swallows the write silently: dephawk would believe its formatter was active
 * while the dependency's forging getter still ran, forging an application frame
 * that is trusted for every capability under `--enforce`. A `defineProperty` with
 * a data value *replaces* that accessor for the duration of the capture.
 *
 * After installing, we verify the active value really is our formatter. If a
 * dependency made the property non-configurable (so `defineProperty` throws) —
 * the narrower, more conspicuous "frozen" residual — we return an **empty**
 * stack rather than a forgeable one, so attribution falls to `unknown` (the
 * default, deny-by-default bucket) instead of believing a planted frame.
 *
 * The saved *descriptor* (not just the value) is restored in `finally`, so the
 * dependency's own error handling is untouched afterwards.
 */
function hardenedCapture(
  boundary: (...args: never[]) => unknown,
  limit?: number,
): string {
  if (FRAMES_ELIDED) {
    // The engine may have dropped the very frame that matters. Same rule as a
    // formatter we cannot install: an empty stack attributes to `unknown` —
    // deny-by-default — rather than to whichever frame happened to survive.
    return '';
  }
  const capture = nativeCaptureStackTrace as
    ((target: object, ctor?: (...args: never[]) => unknown) => void) | undefined;
  const errorGlobal = NativeError as unknown as {
    prepareStackTrace?: unknown;
    stackTraceLimit?: number | undefined;
  };
  const savedDescriptor = Object.getOwnPropertyDescriptor(
    NativeError,
    'prepareStackTrace',
  );
  const savedLimit = errorGlobal.stackTraceLimit;

  let installed = false;
  try {
    if (FORMATTER_SET_BY_ASSIGNMENT) {
      // Never through an accessor: its setter would receive `formatStack`.
      if (
        savedDescriptor !== undefined &&
        'value' in savedDescriptor &&
        savedDescriptor.writable === true
      ) {
        errorGlobal.prepareStackTrace = formatStack;
      }
    } else {
      Object.defineProperty(NativeError, 'prepareStackTrace', {
        value: formatStack,
        configurable: true,
        writable: true,
        enumerable: false,
      });
    }
    installed = errorGlobal.prepareStackTrace === formatStack;
  } catch {
    installed = false; // non-configurable / frozen — documented residual
  }
  if (limit !== undefined) {
    try {
      errorGlobal.stackTraceLimit = limit;
    } catch {
      /* frozen — best effort */
    }
  } else if (typeof savedLimit !== 'number' || savedLimit < STACK_CAPTURE_LIMIT) {
    try {
      errorGlobal.stackTraceLimit = STACK_CAPTURE_LIMIT;
    } catch {
      /* frozen — best effort */
    }
  }
  try {
    if (!installed) {
      return ''; // could not guarantee our formatter — do not trust a forged stack
    }
    lastFormatted = undefined;
    let stack: string | undefined;
    if (typeof capture === 'function') {
      const holder: { stack?: string } = {};
      capture(holder, boundary);
      stack = holder.stack;
    } else {
      stack = new NativeError().stack;
    }
    // Trust only what our own formatter produced. An engine that formats with
    // something else — Bun with its formatter hook detached by a dependency's
    // `defineProperty`/`delete` — yields an empty stack: unknown origin,
    // deny-by-default, never a frame the dependency chose.
    return stack !== undefined && stack === lastFormatted ? stack : '';
  } finally {
    lastFormatted = undefined;
    try {
      if (FORMATTER_SET_BY_ASSIGNMENT) {
        if (installed) {
          errorGlobal.prepareStackTrace = savedDescriptor?.value;
        }
      } else if (savedDescriptor !== undefined) {
        Object.defineProperty(NativeError, 'prepareStackTrace', savedDescriptor);
      } else {
        delete (NativeError as unknown as { prepareStackTrace?: unknown })
          .prepareStackTrace;
      }
    } catch {
      /* frozen — nothing to restore */
    }
    try {
      errorGlobal.stackTraceLimit = savedLimit;
    } catch {
      /* frozen */
    }
  }
}

/**
 * The nearest `frames` frames only — for a question the top of the stack
 * answers, asked often enough that a full capture would be felt.
 */
export function captureNearStack(frames: number): string {
  const stack = hardenedCapture(captureNearStack, frames); // bound first: see captureStack
  return stack;
}

export function captureStack(): string {
  // Deliberately NOT `return hardenedCapture(captureStack)`. JavaScriptCore
  // (Bun) implements ES2015 proper tail calls in strict code, so a call in tail
  // position *replaces* the caller's frame: `captureStack` would vanish from the
  // stack, `captureStackTrace` would never find its boundary, and JSC returns no
  // frames at all — every event on Bun read as unattributed. Binding the result
  // first keeps this frame alive on every engine.
  const stack = hardenedCapture(captureStack);
  return stack;
}

/** Emit a record for a capability and return the decision. */
export function report(
  record: RecordFn,
  capability: Capability,
  detail: string,
  valueSensitive = false,
): Decision {
  return record({
    capability,
    detail,
    rawStack: captureStack(),
    ...(valueSensitive ? { valueSensitive: true } : {}),
  });
}

/**
 * The source location of the frame that called `boundary` — the immediate
 * external caller of a wrapper, with `boundary` and everything above it removed
 * (`at fn (LOC)` → `LOC`). Empty string when it cannot be determined.
 *
 * Used to tell a capability the *runtime itself* exercises apart from the same
 * capability reached by a dependency: they differ only in who the direct caller
 * is. Node compiles its bundled undici/llhttp parser through
 * `WebAssembly.instantiate`, and blocking that would break `fetch` and invent a
 * finding for Node's own plumbing — see the
 * {@link import('./wasm.interceptor.js').WasmInterceptor}.
 */
export function callerLocation(boundary: (...args: never[]) => unknown): string {
  // Shares captureStack's hardening: without it, a dependency's forged
  // `Error.prepareStackTrace` governs this output, and it could fake a
  // `node:internal/deps/` caller to make the WASM interceptor treat its payload
  // as Node's own undici plumbing and skip it entirely. A defeated install
  // yields an empty stack here, so the `node:internal/deps/` prefix check fails
  // closed (the call is recorded, not skipped).
  const stack = hardenedCapture(boundary);
  for (const line of stack.split('\n')) {
    const trimmed = line.trim();
    if (trimmed.startsWith('at ')) {
      const open = trimmed.indexOf('(');
      const location =
        open !== -1 && trimmed.endsWith(')')
          ? trimmed.slice(open + 1, -1)
          : trimmed.slice('at '.length);
      return location.replace(/\\/g, '/');
    }
  }
  return '';
}

/** A loosely-typed function, used only at the Node monkey-patch boundary. */
export type AnyFn = (...args: any[]) => any;

/**
 * Every wrapper {@link patchMethod} installs, so we can recognise one later.
 *
 * A `WeakSet` rather than a marker property: it adds nothing observable to the
 * built-ins we patch, and it cannot be forged by code that only holds the
 * function. The
 * {@link import('./scheduler.interceptor.js').SchedulerInterceptor} uses it to
 * spot an intercepted built-in being handed straight to a scheduler, which is
 * the shape of a call whose owner will have vanished by the time it runs.
 */
const wrappers = new WeakSet<AnyFn>();

/**
 * What each per-package handle stands in front of — see `handles.ts`. Kept
 * here so that a handle on an intercepted built-in is still recognised as one.
 */
const behindHandles = new WeakMap<object, object>();

/** Record that `handle` is one package's copy of `real`. */
export function noteHandle(handle: object, real: object): void {
  behindHandles.set(handle, real);
}

/** The value a handle stands in front of, or the value itself. */
export function behindHandle<T>(value: T): T {
  if ((typeof value !== 'object' && typeof value !== 'function') || value === null) {
    return value;
  }
  return (behindHandles.get(value) as T | undefined) ?? value;
}

/** Whether `value` is a handle some package was given. */
export function isHandle(value: unknown): boolean {
  return (
    (typeof value === 'object' || typeof value === 'function') &&
    value !== null &&
    behindHandles.has(value)
  );
}

/** Whether `value` is a dephawk wrapper around a Node built-in. */
export function isWrapper(value: unknown): value is AnyFn {
  return typeof value === 'function' && wrappers.has(behindHandle(value as AnyFn));
}

/** Whether dephawk is, right now, loading a built-in for its own use. */
export function loadingForSelf(): boolean {
  return ownLoads > 0;
}

/** Own properties that belong to the wrapper itself and must not be copied. */
const INTRINSIC_PROPS = new Set(['length', 'name', 'prototype', 'arguments', 'caller']);

/**
 * Carry the original's own properties onto the wrapper. Node hangs real API on
 * some built-ins — `setTimeout[util.promisify.custom]`, `fs.realpath.native` —
 * and dropping it would break callers that never asked to be monitored.
 */
function inheritProps(original: AnyFn, wrapped: AnyFn): void {
  for (const key of Reflect.ownKeys(original)) {
    if (typeof key === 'string' && INTRINSIC_PROPS.has(key)) {
      continue;
    }
    const descriptor = Object.getOwnPropertyDescriptor(original, key);
    if (descriptor === undefined) {
      continue;
    }
    try {
      Object.defineProperty(wrapped, key, descriptor);
    } catch {
      // Non-configurable on the wrapper — nothing we can do, and not worth
      // failing the whole install over.
    }
  }
}

/**
 * Replace `target[key]` with `wrap(original)`, returning a restore function.
 * If the member is not a function (missing on this runtime), returns null so
 * the caller can degrade gracefully rather than crash.
 */
export function patchMethod<T extends Record<string, any>>(
  target: T,
  key: keyof T & string,
  wrap: (original: AnyFn) => AnyFn,
): (() => void) | null {
  const original = target[key];
  if (typeof original !== 'function') {
    noteAbsent(target, key);
    return null;
  }
  const wrapped = wrap(original as AnyFn);
  inheritProps(original as AnyFn, wrapped);
  wrappers.add(wrapped);
  Object.defineProperty(target, key, {
    value: wrapped,
    writable: true,
    configurable: true,
    enumerable: Object.prototype.propertyIsEnumerable.call(target, key),
  });
  const entry: PatchEntry = {
    owner: currentOwner,
    id: surfaceLabel(target, key),
    target,
    key,
    wrapped,
  };
  patches.push(entry);
  return () => {
    // Forgotten on restore, so repeated install/dispose cycles do not grow the
    // registry or keep a disposed target alive.
    const index = patches.indexOf(entry);
    if (index !== -1) {
      patches.splice(index, 1);
    }
    Object.defineProperty(target, key, {
      value: original,
      writable: true,
      configurable: true,
      enumerable: Object.prototype.propertyIsEnumerable.call(target, key),
    });
  };
}

/**
 * One member dephawk replaced, and enough to check later that it is still the
 * one in place. Deliberately holds the *wrapper*, never the original: the
 * registry is module state a dependency must not be able to turn into a handle
 * on the unpatched built-in, and nothing here needs it — the restore closure
 * keeps its own reference, and that closure is handed only to the Monitor.
 */
interface PatchEntry {
  readonly owner: string | null;
  readonly id: string;
  readonly target: Record<string, unknown>;
  readonly key: string;
  readonly wrapped: AnyFn;
}

/** A member an interceptor wanted and this runtime does not have. */
interface AbsentEntry {
  readonly owner: string | null;
  readonly id: string;
}

/**
 * A hook that does not go through {@link patchMethod} — a proxy over
 * `process.env`, a replaced class, a reassigned global — with its own test for
 * whether it is still the thing in place.
 */
interface CustomEntry {
  readonly owner: string | null;
  readonly id: string;
  readonly inPlace: () => boolean;
}

const customs: CustomEntry[] = [];

/**
 * Declare a hook installed some other way than {@link patchMethod}, so it still
 * shows up in the interceptor's surfaces. Returns the function that forgets it,
 * to be run on dispose alongside the restore.
 */
export function noteSurface(id: string, inPlace: () => boolean): () => void {
  const entry: CustomEntry = { owner: currentOwner, id, inPlace };
  customs.push(entry);
  return () => {
    const index = customs.indexOf(entry);
    if (index !== -1) {
      customs.splice(index, 1);
    }
  };
}

const patches: PatchEntry[] = [];
/** Keyed by `owner\0id`, so reinstalling does not list the same gap twice. */
const absences = new Map<string, AbsentEntry>();

/** The interceptor whose `install` is running, so its patches can be told apart. */
let currentOwner: string | null = null;

/**
 * Run an interceptor's `install` with its patches recorded under `owner`.
 *
 * `install` is synchronous everywhere, so a module-level slot is enough and
 * costs nothing on the hot path — it is read only inside {@link patchMethod},
 * which runs at install time. Nested calls restore the outer owner.
 */
export function withOwner<T>(owner: string, fn: () => T): T {
  const previous = currentOwner;
  currentOwner = owner;
  try {
    return fn();
  } finally {
    currentOwner = previous;
  }
}

function noteAbsent(target: Record<string, unknown>, key: string): void {
  if (currentOwner === null) {
    return; // nobody to report it for
  }
  const id = surfaceLabel(target, key);
  absences.set(`${currentOwner}\0${id}`, { owner: currentOwner, id });
}

/**
 * Where each of `owner`'s surfaces stands right now.
 *
 * - `installed` — dephawk's wrapper is the function on the built-in.
 * - `displaced` — something else has been written over it since. That is
 *   usually another instrumenting library wrapping on top (`graceful-fs`, an APM
 *   agent), in which case the call still reaches dephawk's wrapper underneath;
 *   it is reported as a fact, not as an attack, because the two cannot be told
 *   apart from here.
 * - `absent`    — this runtime has no such member, so there was nothing to
 *   patch. The honest answer to "does dephawk watch X on Bun?".
 *
 * Read through the property descriptor, so a getter planted on the built-in is
 * not invoked by the check.
 */
export function surfacesOf(owner: string): SurfaceState[] {
  const states: SurfaceState[] = [];
  for (const entry of patches) {
    if (entry.owner !== owner) {
      continue;
    }
    let current: unknown;
    try {
      current = Object.getOwnPropertyDescriptor(entry.target, entry.key)?.value;
    } catch {
      current = undefined; // a revoked proxy or hostile trap — counts as displaced
    }
    // A second dephawk wrapper over the first (two interceptors, or two class
    // prototypes that turn out to be one object on this runtime) still chains to
    // this one, so it is not a displacement.
    const inPlace =
      current === entry.wrapped ||
      (typeof current === 'function' && wrappers.has(current as AnyFn));
    states.push({ id: entry.id, state: inPlace ? 'installed' : 'displaced' });
  }
  for (const entry of customs) {
    if (entry.owner !== owner) {
      continue;
    }
    let inPlace = false;
    try {
      inPlace = entry.inPlace();
    } catch {
      inPlace = false;
    }
    states.push({ id: entry.id, state: inPlace ? 'installed' : 'displaced' });
  }
  for (const entry of absences.values()) {
    if (entry.owner === owner) {
      states.push({ id: entry.id, state: 'absent' });
    }
  }
  return states;
}

/** Testing seam: forget every recorded surface. */
export function resetSurfaces(): void {
  patches.length = 0;
  customs.length = 0;
  absences.clear();
}

const targetLabels = new WeakMap<object, string>();

/**
 * A stable, readable name for a patched member: `node:fs.readFileSync`,
 * `node:net.Socket.prototype.connect`, `globalThis.fetch`.
 *
 * Derived from the object alone, so the nineteen interceptors did not each have
 * to learn to name what they patch. A built-in module is known by identity;
 * anything else is looked for one level inside the built-ins dephawk has loaded
 * (`fs.promises`, a class, a class's prototype). Only *data* properties are
 * inspected — several built-ins hang deprecation warnings on getters, and a
 * label is not worth printing one.
 */
function surfaceLabel(target: object, key: string): string {
  let label = targetLabels.get(target);
  if (label === undefined) {
    label = describeTarget(target);
    targetLabels.set(target, label);
  }
  return `${label}.${key}`;
}

function describeTarget(target: object): string {
  if (target === globalThis) {
    return 'globalThis';
  }
  if (target === process) {
    return 'process';
  }
  const direct = builtinNames.get(target);
  if (direct !== undefined) {
    return direct;
  }
  for (const [mod, id] of builtinNames) {
    let names: string[];
    try {
      names = Object.getOwnPropertyNames(mod);
    } catch {
      continue;
    }
    for (const name of names) {
      let value: unknown;
      try {
        const descriptor = Object.getOwnPropertyDescriptor(mod, name);
        if (descriptor === undefined) {
          continue;
        }
        // `fs.promises` is an accessor; Node's own getter there is safe to read.
        value =
          'value' in descriptor
            ? descriptor.value
            : name === 'promises'
              ? (mod as Record<string, unknown>)[name]
              : undefined;
      } catch {
        continue;
      }
      if (value === target) {
        return `${id}.${name}`;
      }
      if (
        typeof value === 'function' &&
        (value as { prototype?: unknown }).prototype === target
      ) {
        return `${id}.${name}.prototype`;
      }
    }
  }
  const ctor = (target as { constructor?: { name?: unknown } }).constructor;
  if (typeof ctor === 'function' && typeof ctor.name === 'string' && ctor.name !== '') {
    return ctor.name === 'Object' ? 'object' : `${ctor.name}.prototype`;
  }
  return 'object';
}

/**
 * The `.prototype` of a constructor-like value, or null when the value is not a
 * function or has no object prototype. Lets interceptors patch class prototype
 * methods (`dns.Resolver`, `dgram.Socket`, `vm.Script`) without unsafe casts,
 * degrading gracefully when a runtime does not expose the class.
 */
export function prototypeOf(value: unknown): Record<string, unknown> | null {
  if (typeof value !== 'function') {
    return null;
  }
  const proto = (value as { prototype?: unknown }).prototype;
  return typeof proto === 'object' && proto !== null
    ? (proto as Record<string, unknown>)
    : null;
}

/** A disposable that runs a set of restore callbacks exactly once. */
export function restorer(restores: readonly (() => void)[]): { dispose(): void } {
  let done = false;
  return {
    dispose(): void {
      if (done) {
        return;
      }
      done = true;
      for (const restore of restores) {
        restore();
      }
    },
  };
}

/**
 * Depth of nested calls currently executing Node's own implementation of an
 * intercepted built-in.
 *
 * Some built-ins read others on the way through. `child_process` copies the
 * whole of `process.env` inside `normalizeSpawnArguments` to build the child's
 * environment, which the env interceptor's proxy sees as the calling package
 * reading every secret in the environment — five invented findings for one
 * `execSync('echo hi')`, and, worse, a drafted policy that hands that package
 * every secret it never asked for. Those reads are the runtime's plumbing, not
 * a decision by anyone's code, so they are not recorded.
 *
 * A package that genuinely reads a secret and passes it to a child does so in
 * its own code, before the call, and is still caught.
 */
let runtimeDepth = 0;

/** Run Node's own implementation of an intercepted call. */
export function asRuntimeInternals<T>(fn: () => T): T {
  runtimeDepth += 1;
  try {
    return fn();
  } finally {
    runtimeDepth -= 1;
  }
}

/** Whether we are currently inside a built-in's own implementation. */
export function inRuntimeInternals(): boolean {
  return runtimeDepth > 0;
}

/**
 * Build a blocked-call error with a consistent, greppable prefix.
 *
 * Redacted like the report is: this message reaches stderr, and under `guard`
 * that stderr is a CI log. A blocked spawn's detail is the command line it was
 * about to run, secrets and all.
 */
export function blockedError(detail: string, reason: string): Error {
  return new Error(`dephawk: blocked ${redactSecrets(detail)} — ${reason}`);
}
