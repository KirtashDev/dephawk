import type { CapabilityInterceptor, Disposable } from '../../application/ports.js';
import { runMadeAt, runScheduled } from '../attribution/scheduling-context.js';
import {
  captureStack,
  isWrapper,
  patchMethod,
  restorer,
  type AnyFn,
  loadBuiltin,
} from './support.js';

const timers = loadBuiltin('node:timers');

/** Where the callback sits in each scheduler's argument list. */
interface SchedulerSpec {
  readonly target: Record<string, unknown>;
  readonly key: string;
  readonly callbacks: readonly number[];
  /** Whether arguments after the callback are passed on to it when it runs. */
  readonly payload?: boolean;
}

/**
 * The scheduler's own wrappers. A wrapper is "an intercepted built-in" to
 * everything below, but these record no capability: `promise.then.bind(promise)`
 * is ordinary code, and treating it as a deferred built-in would capture a
 * stack for every one.
 */
let own = new WeakSet<object>();

/** Functions made out of an intercepted built-in by `bind`. */
const derived = new WeakSet<object>();

/** Whether calling `value` later, from nowhere, would reach an interceptor with nobody on the stack. */
function isDeferrable(value: unknown): value is AnyFn {
  return (
    typeof value === 'function' &&
    ((isWrapper(value) && !own.has(value)) || derived.has(value))
  );
}

/**
 * Preserves attribution across async boundaries. Records nothing itself.
 *
 * A dependency can strip its own name off a call by scheduling an intercepted
 * built-in directly instead of calling it: `setTimeout(fs.readFileSync, 0,
 * '~/.ssh/id_rsa')`, `Promise.resolve(path).then(fs.readFileSync)`. When the
 * timer fires the stack holds only runtime internals — the culprit is long
 * gone, and before dephawk 0.3 that unattributable call was credited to "your
 * code" and allowed even under `--enforce`.
 *
 * So we intercept the schedulers themselves and, at the moment of scheduling,
 * capture the stack — which *does* name the scheduler — into an
 * {@link import('node:async_hooks').AsyncLocalStorage} context that follows the
 * callback to wherever it runs. See
 * {@link import('../attribution/deferred-attributor.js').DeferredAttributor}.
 *
 * Cost control: the stack is only captured when the callback is itself a
 * dephawk wrapper, i.e. an intercepted built-in passed by reference. Ordinary
 * scheduling — the overwhelming majority — pays one `WeakSet` lookup per
 * callback argument and nothing else. A callback the package *does* define
 * needs no help: its own frame is on the stack when it runs.
 *
 * Two shapes hide the built-in one step further, and are followed:
 *
 * - **`bind`.** `fs.readFileSync.bind(null, secret)` is a new function, and no
 *   wrapper; scheduled, emitted to or handed to another built-in as its
 *   callback, it ran with nobody on the stack and was nobody's. So
 *   `Function.prototype.bind` is patched: a function bound *from* an
 *   intercepted built-in — or with one among its bound arguments, which is how
 *   `Reflect.apply.bind(null, fs.readFileSync, …)` reads — remembers the stack
 *   of where it was bound, and offers it whenever it is called from nowhere.
 *   That covers every way of calling it later, not only the schedulers here.
 * - **A built-in passed along as a timer's argument.**
 *   `setTimeout(Reflect.apply, 0, fs.readFileSync, fs, [secret])` schedules a
 *   function dephawk never wrapped; the built-in rides in as its payload.
 *
 * What is not followed: a `Proxy` around a built-in, and a built-in given
 * directly — unbound — as an event listener or as another built-in's callback.
 * Those calls are still recorded and, under `--enforce`, still refused: a call
 * nobody can be named for is held to the default policy. What is lost is the
 * name. See ADR 0012.
 */
export class SchedulerInterceptor implements CapabilityInterceptor {
  readonly name = 'scheduler';

  install(): Disposable {
    const restores: (() => void)[] = [];
    own = new WeakSet();
    const adopt = (target: Record<string, unknown>, key: string): void => {
      const wrapped = target[key];
      if (typeof wrapped === 'function') {
        own.add(wrapped as AnyFn);
      }
    };

    for (const spec of schedulerSpecs()) {
      const restore = patchMethod(
        spec.target,
        spec.key,
        (original) =>
          function (this: unknown, ...args: unknown[]): unknown {
            bindCallbacks(args, spec);
            return Reflect.apply(original, this, args);
          },
      );
      if (restore) {
        adopt(spec.target, spec.key);
        restores.push(restore);
      }
    }

    const functionProto = Function.prototype as unknown as Record<string, unknown>;
    try {
      const restore = patchMethod(
        functionProto,
        'bind',
        (original) =>
          function bind(this: unknown, ...args: unknown[]): unknown {
            const bound = Reflect.apply(original, this, args) as AnyFn;
            return isDeferrable(this) || anyDeferrable(args, 0)
              ? carryBound(bound, captureStack())
              : bound;
          },
      );
      if (restore) {
        adopt(functionProto, 'bind');
        restores.push(restore);
      }
    } catch {
      // Frozen intrinsics: `bind` cannot be replaced, and bound built-ins go
      // unfollowed. The schedulers above are unaffected.
    }

    return restorer(restores);
  }
}

/**
 * The schedulers worth covering. `Promise.prototype.then` also covers `catch`
 * and `finally`, which the spec defines in terms of `then`. `globalThis` and
 * `node:timers` hold separate property slots for the same functions, so both
 * need patching for either import style to be covered.
 */
function schedulerSpecs(): SchedulerSpec[] {
  const global = globalThis as unknown as Record<string, unknown>;
  const timerKeys = ['setTimeout', 'setInterval', 'setImmediate'];

  return [
    ...timerKeys.map((key) => ({ target: global, key, callbacks: [0], payload: true })),
    ...timerKeys.map((key) => ({
      target: timers as unknown as Record<string, unknown>,
      key,
      callbacks: [0],
      payload: true,
    })),
    { target: global, key: 'queueMicrotask', callbacks: [0] },
    {
      target: process as unknown as Record<string, unknown>,
      key: 'nextTick',
      callbacks: [0],
      payload: true,
    },
    {
      target: Promise.prototype as unknown as Record<string, unknown>,
      key: 'then',
      callbacks: [0, 1],
    },
  ];
}

/** Replace any intercepted built-in in `args` with a context-carrying wrapper. */
function bindCallbacks(args: unknown[], spec: SchedulerSpec): void {
  let carried = false;
  for (const position of spec.callbacks) {
    const callback = args[position];
    if (isDeferrable(callback)) {
      args[position] = carryScheduler(callback, captureStack());
      carried = true;
    }
  }
  // The built-in may be cargo instead: `setTimeout(Reflect.apply, 0, fs.rmSync, …)`.
  if (
    !carried &&
    spec.payload === true &&
    typeof args[0] === 'function' &&
    anyDeferrable(args, 1)
  ) {
    args[0] = carryScheduler(args[0] as AnyFn, captureStack());
  }
}

/** Whether any of `args`, from `start` on, is a deferrable built-in. */
function anyDeferrable(args: readonly unknown[], start: number): boolean {
  for (let index = start; index < args.length; index++) {
    if (isDeferrable(args[index])) {
      return true;
    }
  }
  return false;
}

/**
 * A bound built-in that remembers where it was bound. A `Proxy`, so it is still
 * the bound function to anything that looks: same `name`, same `length`, still
 * constructible when its target is.
 */
function carryBound(bound: AnyFn, stack: string): AnyFn {
  const carrier: AnyFn = new Proxy(bound, {
    apply(target, thisArg, args: unknown[]): unknown {
      return runMadeAt(stack, () => Reflect.apply(target, thisArg, args));
    },
    construct(target, args: unknown[], newTarget): object {
      return runMadeAt(
        stack,
        () =>
          Reflect.construct(
            target,
            args,
            newTarget === carrier ? target : newTarget,
          ) as object,
      );
    },
  });
  derived.add(carrier);
  return carrier;
}

function carryScheduler(callback: AnyFn, stack: string): AnyFn {
  return function (this: unknown, ...args: unknown[]): unknown {
    return runScheduled(stack, () => Reflect.apply(callback, this, args));
  };
}
