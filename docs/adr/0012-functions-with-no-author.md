# 12. Functions with no author, and where the work began

- Status: accepted
- Date: 2026-12-23
- Follows: [ADR 0004](0004-async-attribution-and-unknown-origin.md)

## Context

Attribution reads the stack. ADR 0004 dealt with the first way to have nothing
on it: hand a built-in straight to a scheduler (`setTimeout(fs.readFileSync, 0,
path)`), so that when the read happens only the runtime's frames are left. The
scheduler interceptor captures the stack at the scheduling site, and a call
nobody can be named for is `unknown` — held to the default policy, never
treated as the application's.

That second rule is what keeps the rest of this from being a bypass. But it
leaves the name out, and there were easy ways to lose it:

| shape                                                       | at the call | named before |
| ----------------------------------------------------------- | ----------- | ------------ |
| `setTimeout(fs.readFileSync, 0, path)`                      | no frames   | yes          |
| `setTimeout(fs.readFileSync.bind(null, path), 0)`           | no frames   | **no**       |
| `fs.stat(file, fs.readFileSync.bind(null, path))`           | no frames   | **no**       |
| `process.once('exit', fs.rmSync.bind(null, dir))`           | no frames   | **no**       |
| `setTimeout(Reflect.apply, 0, fs.readFileSync, fs, [path])` | no frames   | **no**       |
| `setTimeout(new Proxy(fs.readFileSync, {}), 0, path)`       | no frames   | **no**       |

Each of those was recorded, and blocked under `--enforce`. In observe mode — the
mode most people run — the report said `(unattributed)` and the reader was left
to work out which of four hundred packages it was.

## Decision

### 1. A function made from a built-in remembers where it was made

`bind` is how a built-in becomes a function with no author: the result is not
the wrapper dephawk installed, and not code anyone wrote. So
`Function.prototype.bind` is patched. When what is being bound is an
intercepted built-in — or has one among its bound arguments, which is what
`Reflect.apply.bind(null, fs.readFileSync, …)` and
`Function.prototype.call.bind(fs.readFileSync)` are — the result carries the
stack of the `bind` call, and offers it whenever it is later called with nobody
on the stack.

That is one hook for every way of calling it later: a timer, an event, another
built-in's callback, a native callback. The carrier is a `Proxy` over the real
bound function, so `name`, `length` and constructibility are unchanged.

Three rules keep it honest and cheap:

- **It only ever fills a blank.** The remembered stack is consulted when the
  live stack names nobody. A library that exports `fs.readFile.bind(fs)` made
  the function; when the application calls it, the call is the application's.
- **No async context.** The stack lives in a plain variable for the length of
  the call. A bound built-in can be a hot path (a bundler's
  `fs.stat.bind(fs)`), and entering an `AsyncLocalStorage` store on each call
  would switch async-context tracking on for the whole process.
- **The scheduler's own wrappers do not count.** `promise.then.bind(promise)`
  and `setTimeout.bind(null, fn)` are ordinary code.

Measured: binding an ordinary function costs 24 ns more (12 → 36 ns). Calling
a bound function, ordinary or built-in, costs the same as before.

### 2. A built-in passed as a timer's argument is followed

`setTimeout(fn, ms, ...args)` passes `args` to `fn`. If one of them is an
intercepted built-in, the callback is wrapped as if it were one.

### 3. Otherwise: say where the work began

Some shapes are not followed (below). For those there is one more thing
knowable: a package's top-level code runs when it is first required, and
everything that load starts — timers, promises, I/O — can be made to carry the
package's name, by running the module body inside an `AsyncLocalStorage` store.

That is weak evidence. It says _when_ the work began, not _who_ is doing it: if
package A calls B's `setup()` while A loads, B's deferred work carries A's
name. So it is used as exactly that:

- It is reported as a lead — `(unattributed · began in quiet-loader)` — and in
  the event as `initiator`.
- **It never decides anything.** The call is still nobody's, and is judged by
  the default policy. If it were judged as the named package's, a package could
  borrow another's permissions by arranging to be called during its load.
- It is collected only where it is free. On Node 24 and later the runtime
  tracks async context natively. Before that, an active store makes every
  `await` in the process two to three times slower:

  | Node | `await null`, no store | with a store active |
  | ---- | ---------------------- | ------------------- |
  | 20   | 49 ns                  | 117 ns              |
  | 22   | 38 ns                  | 120 ns              |
  | 24   | 38 ns                  | 34 ns               |

  A hint is not worth that. On Node 20 and 22, Bun and Deno the report says
  `(unattributed)` as before.

## What is still not followed

- **A `Proxy` around a built-in.** A different function, made by no call
  dephawk patches. Wrapping the `Proxy` constructor would tax every reactive
  framework in the process.
- **A built-in given unbound** as an event listener or as another built-in's
  callback. Its arguments are then whatever the emitter passes, which is rarely
  what an attacker wants — but not never.
- **ES modules** for the lead in §3: they are not compiled through
  `Module.prototype._compile`.
- **Work begun from a function the application called.** The lead exists for
  what a package's _load_ starts. A package whose exported `init()` is called
  by the application runs in the application's context; its named shapes (§1,
  §2) are still followed, the rest is `(unattributed)`.

None of these is a way to be _allowed_ something. Every one is recorded, and
under `--enforce` refused, because a call nobody can be named for is held to
the default policy. What they cost is the name in the report.
