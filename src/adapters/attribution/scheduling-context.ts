import { AsyncLocalStorage } from 'node:async_hooks';

/**
 * Carries the stack captured where a deferred call was *scheduled* into the
 * turn where it finally runs.
 *
 * A callback that a package schedules but does not define — `setTimeout(
 * fs.readFileSync, 0, secret)` — leaves no frame of its own on the stack when
 * the timer fires; only runtime internals remain. The scheduling site is the
 * only place the culprit is visible, so
 * {@link import('../interceptors/scheduler.interceptor.js').SchedulerInterceptor}
 * records it there and {@link import('./deferred-attributor.js').DeferredAttributor}
 * reads it back here when the live stack turns up unattributable.
 *
 * `AsyncLocalStorage` propagates through nested async work for free, so a chain
 * of deferrals keeps pointing at whoever started it.
 */
const storage = new AsyncLocalStorage<string>();

/** Run `fn` with `stack` recorded as the scheduling site of the current turn. */
export function runScheduled<T>(stack: string, fn: () => T): T {
  return storage.run(stack, fn);
}

/**
 * The stack of where the function now running was *made*, for the duration of
 * one synchronous call.
 *
 * `fs.readFileSync.bind(null, secret)` is a function with no author: wherever it
 * is finally called from — a timer, an event, another built-in's callback — no
 * frame of the package that made it is on the stack. Where it was made is the
 * only place the package is visible. Kept in a plain variable rather than the
 * `AsyncLocalStorage` above because a bound built-in can be a hot path (a
 * bundler's `fs.stat.bind(fs)`), and entering a store on every call would switch
 * async context tracking on for the whole process.
 */
let madeAt: string | undefined;

/** Run `fn` with `stack` recorded as where the function being called was made. */
export function runMadeAt<T>(stack: string, fn: () => T): T {
  const previous = madeAt;
  madeAt = stack;
  try {
    return fn();
  } finally {
    madeAt = previous;
  }
}

/**
 * The scheduling site of the current turn, or undefined outside one. Where the
 * running function was made comes first: it is the more specific of the two.
 */
export function schedulingStack(): string | undefined {
  return madeAt ?? storage.getStore();
}

/**
 * The package whose module was being loaded when the current chain of work
 * began — carried by the runtime through every timer, promise and I/O callback
 * that load started.
 *
 * It is the weakest evidence dephawk has, and is used as such: when nothing on
 * any stack names anybody, it says where to look. It never decides what a call
 * is allowed to do. See ADR 0012.
 */
const loading = new AsyncLocalStorage<string | null>();

/**
 * Whether carrying that context costs nothing. On Node 24 and later the
 * runtime tracks async context natively; before that, turning it on makes every
 * `await` in the process two to three times slower (measured — ADR 0012), which
 * is not a price to charge for a hint.
 */
export const INITIATOR_TRACKING: boolean = ((): boolean => {
  const versions = process.versions as { node?: string; bun?: string };
  if (
    typeof versions.bun === 'string' ||
    typeof (globalThis as { Deno?: unknown }).Deno !== 'undefined'
  ) {
    return false;
  }
  return Number((versions.node ?? '0').split('.')[0]) >= 24;
})();

/** Run a module's body as the package it belongs to (null: the application). */
export function runLoading<T>(owner: string | null, fn: () => T): T {
  return loading.run(owner, fn);
}

/** The package whose load began the current chain of work, if any. */
export function initiator(): string | undefined {
  return loading.getStore() ?? undefined;
}

/**
 * Stacks that explain the current call when its own stack does not, most
 * specific first.
 *
 * A write to a socket is often made by nobody: `http` flushes a request body
 * from a connect callback, and by then the package that asked for the request
 * is off the stack. What is known instead is who built the request, who opened
 * the socket and who last dialled that host — each a stack captured at the
 * time. Synchronous on purpose: these explain one call, and must not follow the
 * work that call goes on to start.
 */
let causes: readonly string[] | undefined;

/** Run `fn` with `stacks` on offer as explanations for what it records. */
export function runWithCauses<T>(stacks: readonly string[], fn: () => T): T {
  const previous = causes;
  causes = stacks;
  try {
    return fn();
  } finally {
    causes = previous;
  }
}

const NO_CAUSES: readonly string[] = Object.freeze([]);

/** The explanations on offer for the current call, most specific first. */
export function causeStacks(): readonly string[] {
  return causes ?? NO_CAUSES;
}
