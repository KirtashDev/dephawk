/**
 * Whose handle is being called, right now.
 *
 * A dependency that `require`s a built-in is given its own copy of it (see the
 * module-loader interceptor). Calling a function on that copy runs it inside
 * {@link runAsHandle}, so that for the length of the call dephawk knows which
 * package the function was handed to — whatever the stack says, and whoever
 * ended up making the call.
 *
 * A plain variable rather than an `AsyncLocalStorage`: the capability check a
 * built-in triggers happens synchronously inside the call, and this is on the
 * path of every one of them.
 */
let owner: string | undefined;

/** Run `fn` as a call on `handleOwner`'s copy of a built-in. */
export function runAsHandle<T>(handleOwner: string, fn: () => T): T {
  const previous = owner;
  owner = handleOwner;
  try {
    return fn();
  } finally {
    owner = previous;
  }
}

/** The package whose handle is being called, if any. */
export function handleOwner(): string | undefined {
  return owner;
}
