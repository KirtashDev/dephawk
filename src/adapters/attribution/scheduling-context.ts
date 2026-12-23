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

/** The scheduling site of the current turn, or undefined outside one. */
export function schedulingStack(): string | undefined {
  return storage.getStore();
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
