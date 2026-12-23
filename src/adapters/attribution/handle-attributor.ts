import type { Attribution, Attributor } from '../../application/ports.js';
import { handleOwner } from './handle-context.js';

/**
 * Adds, to whatever the stack said, the package whose handle is being called.
 *
 * The two are different facts. The stack says who is running; the handle says
 * who was given the function. They differ exactly when a call has been handed
 * to somebody else to make — `_.attempt(fs.readFileSync, secret)`, or a
 * callback a granted package invokes later — which is when the stack alone
 * names the wrong party.
 *
 * It is never used to *name* the caller: a handle can be passed around, so
 * owning one proves less than being on the stack does. It is one more party
 * that has to be allowed.
 *
 * Not for the user's own code: when the application's frame is the one making
 * the call, it is the application's call, whoever imported the function.
 * `fs-extra` re-exports the functions of `fs` it was handed; an application
 * that calls `fse.readFileSync(path)` chose the path, and `fs-extra` — with no
 * frame of its own on the stack — did nothing to answer for. (A dependency
 * that wants the application to make a call for it has to get the application
 * to do so, and then it is on the stack: that is the chain, not the handle.)
 */
export class HandleAttributor implements Attributor {
  private readonly inner: Attributor;

  constructor(inner: Attributor) {
    this.inner = inner;
  }

  attribute(rawStack: string): Attribution {
    const attribution = this.inner.attribute(rawStack);
    const handle = handleOwner();
    if (
      handle === undefined ||
      handle === attribution.package ||
      attribution.origin === 'application'
    ) {
      return attribution;
    }
    return { ...attribution, handle };
  }
}
