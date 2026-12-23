# 8. Interceptor surfaces, install isolation, and an unreachable teardown

- Status: accepted
- Date: 2026-12-23
- Follows: [ADR 0005](0005-protecting-the-guard-audit-log.md)

## Context

Three things about how interceptors are installed and removed had been left
implicit, and each had a cost.

**The teardown was reachable.** `register.js` reported on exit from listeners
on `process`, and those listeners called `monitor.stop()` before reporting.
`process.listeners('exit')` returns a process's listeners to any code that asks.
A dependency that ran them by hand — long before the program ended — restored
every built-in to its original for the rest of the run, and in standalone mode
spent the one report on an empty run so the real one never printed. Reproduced
against 0.15.0 in all three shapes (`--import` observe, `--import` enforce,
`dephawk run --enforce`): a read that policy denies went through unblocked and,
standalone, unreported. Earlier hardening had protected the listeners from being
_removed_ (0.6.9, 0.8.2); nothing had asked what happens when they are _called_.

**Installation was all-or-nothing.** `Monitor.start` mapped over the
interceptors, so one `install` that threw abandoned the rest. That already
happened once: an eager `require('node:trace_events')`, which throws inside a
worker thread, took the whole monitor down and every worker ran unwatched
(0.14).

**Coverage was a hand-written claim.** "19 interceptors" says nothing about
which members are hooked on the runtime in front of you. The table in the README
was true of Node and written by a person; on Bun, where several built-ins have a
different shape, the honest answer was not available anywhere.

## Decision

1. **Nothing a monitored program can reach leads to the teardown.** The exit
   listeners no longer call `monitor.stop()` — there is nothing to restore in a
   process that is ending — and guard mode installs no `exit` listener at all.
   The `Disposable` an interceptor returns goes to the `Monitor` and nowhere
   else. This is now part of the `CapabilityInterceptor` contract, in words, in
   `ports.ts`.

2. **A listener must be safe to call early and often.** The standalone handlers
   report whenever there are events the last report did not cover, instead of
   latching "finished". An early call prints an early report; the real exit
   prints the complete one.

3. **Each interceptor is installed on its own.** `Monitor.start` catches a
   failing `install`, keeps going, and records the failure in `Monitor.health()`.
   What to do about a degraded monitor is decided by the caller: `register.js`
   warns and continues in observe mode, and refuses to start in enforce mode.
   Observe is a recording, and a recording with a known gap is still worth
   having; enforce is a promise, and a promise with a silent gap is worse than a
   failed start.

4. **Interceptors declare their surfaces, and the declaration is free.**
   `patchMethod` records every member it replaces under whichever interceptor
   is installing, so none of the nineteen had to change. A hook installed some
   other way (the `process.env` proxy, the replaced `Worker` class, `fetch`,
   Bun's globals) registers itself with `noteSurface`. Each surface reads as
   `installed`, `absent` (the runtime has no such member) or `displaced`
   (something has been written over it). `dephawk doctor [node|bun|deno]`
   prints the result for a real runtime.

## Consequences

- `displaced` is reported as a fact, not as an attack. Another instrumenting
  library wrapping on top of dephawk's hook — `graceful-fs`, an APM agent —
  looks exactly like a dependency overwriting it, and in the common case the
  call still reaches dephawk's wrapper underneath. Without access to the
  original built-in an overwrite gains an attacker nothing, which is why
  decision 1 matters more than detecting displacement does.
- The surface registry holds dephawk's _wrappers_, never the originals. It is
  module state, and module state must not be a way to get the unpatched
  function back.
- A hook count is what dephawk patches, not what it catches. `doctor` says so
  in its own output.
- An interceptor that fails to install under `--enforce` now stops the process
  with a message naming it. Before, it also stopped the process — with whatever
  error the built-in happened to throw.

## Not done

Probing surfaces on a timer during the run. It would catch a displacement
sooner, but it reports something that is usually benign, and a timer in every
monitored process is not free. `Monitor.health()` can be called at any point by
whoever wants to.
