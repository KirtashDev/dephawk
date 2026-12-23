# 11. The process acting on itself

- Status: accepted
- Date: 2026-12-23

## Context

Every interceptor so far guards a way of reaching _out_ of the process: a file,
a socket, a child, a native addon. A package can also act on the process it is
running in, and several of those acts arrive at the same place as a guarded one
without passing the function that guards it:

| what a package calls                 | what it amounts to                    | what saw it |
| ------------------------------------ | ------------------------------------- | ----------- |
| `process.execve(file, args, env)`    | running another program               | nothing     |
| `process.kill(pid, sig)`             | the `kill` command                    | nothing     |
| `process.kill(pid, 'SIGUSR1')`       | `inspector.open()` in that process    | nothing     |
| `v8.setFlagsFromString('--allow-…')` | changing how later code is compiled   | nothing     |
| `new WASI({ preopens })`             | filesystem access through native code | nothing     |
| `process.loadEnvFile(path)`          | reading a `KEY=value` file            | nothing     |
| `bun:ffi` `dlopen` / `read`          | a native addon / a memory dump        | nothing     |
| `process.reallyExit()`, `abort()`    | ending with no `exit` event           | nothing     |

The last row is of a different kind. It reaches nothing — it removes the
report. In standalone mode the report is written by an `exit` listener, and
those calls, like `execve` and a fatal signal a process sends itself, end the
process without running one.

## Decision

One interceptor, `runtime`, and **no new capability**. Each act is recorded as
the capability it is another door to, so the policy a user already wrote
decides it: a package allowed to spawn may `execve`; one that is not, may not.

- `execve` → `process.spawn`, detail `execve <file> <args>`. `execve` is a
  command starter to the technique detectors, so an alternate-runtime escape or
  a registry publish made this way is still named. Monitoring is restored in
  the environment the new image is given, exactly as for a child.
- `process.kill` at another process → `process.spawn`, detail
  `kill -SIGTERM (parent process)`. The target is named by role, never by id:
  an id differs on every run, and a detail that differs on every run is new
  behaviour to every baseline. Signal `0` is a question, not an act, and is not
  recorded. A process signalling itself is not recorded either — `signal-exit`
  re-raises signals this way in nearly every CLI.
- `SIGUSR1` (on Node) and `_debugProcess` → `code.eval`.
- `v8.setFlagsFromString` → `code.eval`, detail the flags.
- `new WASI` with preopened directories → `process.native`, detail the
  directories. With none it has a clock and random numbers, and is not
  recorded.
- `process.loadEnvFile` → the `fs.read` of the file, by the fs interceptor's own
  rules.
- `bun:ffi` binders → `process.native`; raw reads → `process.memory`.

And one registry, `beforeAbruptExit`: whoever owns the report leaves its
synchronous flush there, and `reallyExit`, `abort`, `execve` and a
self-addressed signal with no listener run it on the way out.

## Consequences

- A package that only does what its policy allows sees no difference.
- A package that calls `process.kill` on other processes (`tree-kill`, a dev
  server reaping its workers) now shows a `spawn kill …` row. Such packages
  spawn already; under `--enforce` the same `spawn: true` covers it.
- `node:wasi` is loaded when dephawk installs, with its experimental warning
  suppressed for that load — as `node:sqlite` already is. A program that uses
  WASI itself no longer sees that warning.

## What this does not do

- **Survive an end it cannot see coming.** `SIGKILL` from outside, a native
  crash, the OOM killer: no JavaScript runs. `dephawk guard` streams events to
  its sink as they happen for this reason; standalone mode cannot.
- **Follow `execve` into a program that is not Node.** Monitoring is restored
  through `NODE_OPTIONS`; a shell or a Python interpreter ignores it — as with
  any spawned child.
- **Read what WASI or FFI code then does.** Both are native. The event is the
  grant; what is done with it is outside what a JavaScript monitor sees.
- **Cover Deno's own API.** `Deno.kill`, `Deno.dlopen` and `Deno.Command` are
  not intercepted; Deno's permission flags are the tool there.
