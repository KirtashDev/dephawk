import type { Attribution, Attributor } from '../../application/ports.js';
import { StackAttributor } from './stack-attributor.js';
import { causeStacks, initiator, schedulingStack } from './scheduling-context.js';

/** Separates the live stack from the scheduling stack in a joined trace. */
export const SCHEDULED_FROM = '--- scheduled from ---';

/**
 * An {@link Attributor} that falls back to the *scheduling* stack when the live
 * one names nobody.
 *
 * Deferring a call through a callback the package did not write —
 * `setTimeout(fs.readFileSync, 0, secret)`, `.then(fs.readFileSync)` — erases
 * the culprit from the stack that exists when the call finally happens. The
 * {@link import('../interceptors/scheduler.interceptor.js').SchedulerInterceptor}
 * captures the stack at the scheduling site instead, and this decorator uses it
 * whenever the inner attributor comes back `unknown`.
 *
 * A live stack that names a dependency is never overridden: it identifies the
 * immediate caller, which is the most specific answer there is. The reported
 * frames keep both halves, separated by {@link SCHEDULED_FROM}, so the report
 * shows where the call was armed as well as where it went off.
 *
 * Some calls have a second kind of history: a write to a socket happens long
 * after whoever opened the connection or made the request has returned. An
 * interceptor that knows those earlier stacks offers them with
 * {@link import('./scheduling-context.js').runWithCauses}, most specific first.
 * They are consulted after the scheduling stack when the live one names nobody,
 * and — the one case where a live answer gives way — when the live stack shows
 * only the application and the first cause that names anyone names a
 * dependency. Resuming after an `await` inside a dependency can leave nothing
 * but the application's own async frames on the stack (it does on Deno); the
 * dependency that opened the connection is the truer answer.
 *
 * A cause can also *grant* application trust: data written from an
 * unattributable callback to a socket the application opened is the
 * application's. A dependency that gets hold of such a socket and writes to it
 * with its own frames on the stack is still caught by the live stack; one that
 * arranges to have no frames at all is not. ADR 0009 records that as accepted.
 *
 * And when every stack names nobody, the last thing known is the package whose
 * module load began the work (see
 * {@link import('./scheduling-context.js').initiator}). That is reported next to
 * the call and changes nothing about how it is judged.
 */
export class DeferredAttributor implements Attributor {
  private readonly inner: Attributor;

  constructor(inner: Attributor = new StackAttributor()) {
    this.inner = inner;
  }

  attribute(rawStack: string): Attribution {
    const direct = this.withWhoScheduledIt(this.inner.attribute(rawStack));
    if (direct.origin === 'dependency') {
      return direct;
    }

    // The scheduling site first, then whatever else is on offer as an
    // explanation for this call (see `runWithCauses`). The first that names
    // anybody is the answer; one that names nobody is not an answer.
    const scheduled = schedulingStack();
    const candidates =
      direct.origin === 'unknown' && scheduled !== undefined
        ? [scheduled, ...causeStacks()]
        : causeStacks();
    for (const candidate of candidates) {
      const deferred = this.inner.attribute(candidate);
      if (deferred.origin === 'unknown') {
        continue;
      }
      // A live stack that shows only the application is weak evidence for a
      // call that was deferred: an `await` in the user's code is enough to put
      // it there, long after the dependency that built the request has
      // returned. So where an explanation names a dependency, that wins — the
      // same rule the stack itself is read by. It never works the other way:
      // an explanation cannot turn a call into the application's.
      if (direct.origin === 'application' && deferred.origin !== 'dependency') {
        break;
      }
      return {
        package: deferred.package,
        origin: deferred.origin,
        frames: [...direct.frames, SCHEDULED_FROM, ...deferred.frames],
        // Whoever stood under the scheduling site stands under this call too.
        ...(deferred.chain === undefined ? {} : { chain: deferred.chain }),
        ...this.installerOf(direct, deferred, candidates),
      };
    }
    if (direct.origin === 'unknown') {
      // Nothing names anybody. If this work began while a package was being
      // loaded, say so — as a lead. The call stays nobody's: it is judged by
      // the default policy, not that package's. A package that could have a
      // call judged as another's by getting itself called during that one's
      // load would be borrowing its permissions.
      const began = initiator();
      if (began !== undefined) {
        return { ...direct, initiator: began };
      }
    }
    return direct;
  }

  /**
   * Whether a call explained by another stack is the package manager's own.
   *
   * The case this is for: npm writes a request that carries its registry
   * token. The bytes leave from the stream's internals — a live stack with
   * nobody on it — and the call is explained by the stacks of whoever wrote to
   * that socket. If the explanation is the installer's, the call is: but only
   * if **every** stack on offer is, and the live one has nobody else's frame.
   * One writer who is not the installer, and it is not the installer's call.
   */
  private installerOf(
    direct: Attribution,
    deferred: Attribution,
    candidates: readonly string[],
  ): { installer?: boolean } {
    if (deferred.installer === undefined && direct.installer === undefined) {
      return {};
    }
    const whole =
      direct.installer !== false &&
      deferred.installer === true &&
      candidates.every((each) => this.inner.attribute(each).installer !== false);
    return { installer: whole };
  }

  /**
   * A live stack that is the package manager's own, scheduled by somebody who
   * is not: `setTimeout(npmsOwnSpawn, 0, 'sh', ['-c', …])` from code that got
   * itself loaded into the package manager's process. The frames at the call
   * are all the installer's; the hand that set it going is not. The installer
   * is granted what it does as the installer, so the mark comes off.
   */
  private withWhoScheduledIt(direct: Attribution): Attribution {
    if (direct.installer !== true) {
      return direct;
    }
    const scheduled = schedulingStack();
    if (scheduled === undefined) {
      return direct;
    }
    return this.inner.attribute(scheduled).installer === false
      ? { ...direct, installer: false }
      : direct;
  }
}
