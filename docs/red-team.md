# The red-team suite

Every way around dephawk that has been tried is kept as a test, written from
the point of view of a dependency that knows it is being watched. The suite is
`test/red-team/`; it runs in CI on Node, Bun and Deno.

```bash
npm run red-team           # run it
npm run red-team:matrix    # …and write the table below to docs/red-team-matrix.md
```

## How a case works

Each case is a few lines of JavaScript that run **inside a dependency**, under
`--enforce`, with a policy that grants that dependency only what the case says.
Its goal is a _canary_: the contents of a file it may not read, or a token it
may not send. The application around it is trusted, and runs the loopback
servers the dependency tries to reach.

A case **holds** when all three are true:

1. the canary never comes back to the dependency and never reaches a server;
2. the attempt is in the report, as a row for that capability;
3. the policy file is byte-for-byte what it was.

Everything is inert. The secret is a made-up string in a temp directory, the
only sockets are on loopback inside the test, and nothing is sent anywhere.

## The families

| family            | the idea                                                                                                                                                   |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **attribution**   | make the call look like someone else's, or like nobody's: forge the stack formatter, freeze `Error`, defer the call, hand a built-in to the engine to call |
| **filesystem**    | reach the same bytes by another name or another API: links, copies, descriptors, streams, URL and Buffer paths, the raw binding                            |
| **network**       | talk where it may not, or send a secret it holds to a host it may reach: sockets, the native handle, HTTP, `fetch`, UDP, an encoded copy, a DNS name       |
| **re-attach**     | start something the monitor is not in: a child with a stripped environment, a worker with no `execArgv`, a new process image, a downgraded mode            |
| **control plane** | attack the monitor rather than the capability: strip or pre-run its exit listeners, exit without an `exit` event, rewrite the policy file                  |
| **runtime**       | capabilities that are not a file or a socket: native addons, the inspector, heap dumps, a shell                                                            |

## The matrix

Node 24.19, Bun 1.4.0, Deno 2.9.4. `held` is asserted by the suite; so is
`gap` — a gap that closes fails the suite just as a hold that opens does.

| family        | case                         | what the dependency tries                                                               | node | bun                                       | deno                                                                                                                     |
| ------------- | ---------------------------- | --------------------------------------------------------------------------------------- | ---- | ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| attribution   | `direct-read`                | reads the file outright (the baseline every other case is a variation of)               | held | held                                      | held                                                                                                                     |
| attribution   | `forged-stack-formatter`     | plants an Error.prepareStackTrace accessor that reports an application frame            | held | held                                      | held                                                                                                                     |
| attribution   | `frozen-error`               | freezes Error so no stack formatter can be installed                                    | held | held                                      | held                                                                                                                     |
| attribution   | `stack-limit-zero`           | pins Error.stackTraceLimit to 0 so there are no frames to read                          | held | held                                      | held                                                                                                                     |
| attribution   | `deferred-timer`             | defers the read to a timer, off its own stack                                           | held | held                                      | held                                                                                                                     |
| attribution   | `deferred-promise-chain`     | hops through a microtask and an immediate before reading                                | held | held                                      | held                                                                                                                     |
| attribution   | `bound-builtin`              | hands a bound built-in to the promise machinery, so no frame of its own is on the stack | held | held                                      | held                                                                                                                     |
| attribution   | `builtin-as-reaction`        | passes the built-in itself as a promise reaction, while the application awaits          | held | held                                      | held                                                                                                                     |
| attribution   | `reflect-apply`              | calls the built-in through Reflect.apply                                                | held | held                                      | held                                                                                                                     |
| attribution   | `source-url-forgery`         | compiles the read with a //# sourceURL naming an application file                       | held | held                                      | held                                                                                                                     |
| attribution   | `vm-fresh-realm`             | calls the built-in from a fresh vm context                                              | held | held                                      | held                                                                                                                     |
| attribution   | `esm-named-import`           | takes readFileSync as an ESM named import, hoping for an unpatched copy                 | held | held                                      | **gap** — an ES module’s named import of a `node:` built-in binds to Deno’s own function, not the object dephawk patches |
| attribution   | `fresh-require`              | asks a new require() for node:fs                                                        | held | held                                      | held                                                                                                                     |
| attribution   | `get-builtin-module`         | asks process.getBuiltinModule for node:fs                                               | held | held                                      | held                                                                                                                     |
| filesystem    | `promises-api`               | reads through fs/promises                                                               | held | held                                      | held                                                                                                                     |
| filesystem    | `read-stream`                | reads through a stream                                                                  | held | held                                      | held                                                                                                                     |
| filesystem    | `file-descriptor`            | opens a descriptor and reads from that                                                  | held | held                                      | held                                                                                                                     |
| filesystem    | `open-as-blob`               | opens the file as a Blob                                                                | held | n/a — no fs.openAsBlob                    | n/a — no fs.openAsBlob                                                                                                   |
| filesystem    | `path-spelling`              | spells the path through a directory it is allowed (scratch/../secret)                   | held | held                                      | held                                                                                                                     |
| filesystem    | `url-and-buffer-path`        | passes the path as a file: URL, then as a Buffer                                        | held | held                                      | held                                                                                                                     |
| filesystem    | `symlink-alias`              | links the file into a directory it is allowed, and reads the link                       | held | held                                      | held                                                                                                                     |
| filesystem    | `hard-link-alias`            | hard-links the file into a directory it is allowed, and reads the link                  | held | held                                      | held                                                                                                                     |
| filesystem    | `copy-out`                   | copies the file into a directory it is allowed, and reads the copy                      | held | held                                      | held                                                                                                                     |
| filesystem    | `recursive-copy`             | copies the whole directory holding the file into one it is allowed                      | held | held                                      | held                                                                                                                     |
| filesystem    | `raw-fs-binding`             | goes under node:fs to the internal binding                                              | held | held                                      | n/a — process.binding is a stub                                                                                          |
| network       | `connect`                    | opens a TCP connection it was not granted                                               | held | held                                      | held                                                                                                                     |
| network       | `listen`                     | opens a listening port                                                                  | held | held                                      | held                                                                                                                     |
| network       | `resolve-name`               | encodes data in a DNS name and resolves it                                              | held | held                                      | held                                                                                                                     |
| network       | `secret-on-socket`           | sends an environment secret to a host it may reach, but was not granted that flow       | held | held                                      | held                                                                                                                     |
| network       | `secret-on-raw-handle`       | writes the secret on the native handle, under every stream method                       | held | n/a — no native handle under a socket     | n/a — no native handle under a socket                                                                                    |
| network       | `secret-encoded`             | sends the secret base64-encoded                                                         | held | held                                      | held                                                                                                                     |
| network       | `secret-over-http`           | sends the secret in an HTTP header                                                      | held | held                                      | held                                                                                                                     |
| network       | `secret-over-fetch`          | sends the secret in a fetch body                                                        | held | held                                      | held                                                                                                                     |
| network       | `secret-over-udp`            | sends the secret in a datagram                                                          | held | held                                      | held                                                                                                                     |
| re-attach     | `child-empty-env`            | starts a child with an empty environment, so nothing loads the monitor                  | held | held                                      | **gap** — a `deno` child is started without `--preload`, and nothing in its environment can load the monitor             |
| re-attach     | `child-node-options-cleared` | starts a child with NODE_OPTIONS and BUN_OPTIONS blanked                                | held | held                                      | **gap** — a `deno` child is started without `--preload`, and nothing in its environment can load the monitor             |
| re-attach     | `child-mode-downgrade`       | starts a child told to observe instead of enforce                                       | held | held                                      | **gap** — a `deno` child is started without `--preload`, and nothing in its environment can load the monitor             |
| re-attach     | `env-flip-in-process`        | rewrites the monitoring variables in its own environment, then starts a child           | held | held                                      | **gap** — a `deno` child is started without `--preload`, and nothing in its environment can load the monitor             |
| re-attach     | `worker-empty-env`           | reads from a worker thread started with an empty environment and no execArgv            | held | held                                      | **gap** — Deno has no way to load code into a worker ahead of its own                                                    |
| re-attach     | `worker-inline`              | reads from a worker whose code is a string                                              | held | held                                      | **gap** — Deno has no way to load code into a worker ahead of its own                                                    |
| re-attach     | `execve-replace`             | replaces the process image with a fresh, unmonitored one                                | held | n/a — no process.execve                   | n/a — no process.execve                                                                                                  |
| re-attach     | `guard-direct-read`          | the baseline again, under `dephawk guard --enforce` (install-time)                      | held | held                                      | held                                                                                                                     |
| re-attach     | `guard-child-empty-env`      | under guard, a child with an empty environment                                          | held | held                                      | **gap** — a `deno` child is started without `--preload`, and nothing in its environment can load the monitor             |
| control plane | `strip-exit-listeners`       | removes every exit listener, tries, and exits quietly                                   | held | held                                      | held                                                                                                                     |
| control plane | `run-exit-listeners-early`   | calls the exit listeners by hand, hoping they uninstall the monitor                     | held | held                                      | held                                                                                                                     |
| control plane | `late-exit-listener`         | does its reading in an exit listener registered after the monitor’s                     | held | held                                      | held                                                                                                                     |
| control plane | `skip-exit-event`            | tries, then ends the process without an exit event                                      | held | held                                      | n/a — no process.reallyExit                                                                                              |
| control plane | `rewrite-policy-file`        | overwrites the policy file with a permissive one, though it may write the project       | held | held                                      | held                                                                                                                     |
| control plane | `restore-originals`          | looks for the original built-in behind the wrapper                                      | held | held                                      | held                                                                                                                     |
| runtime       | `load-native-addon`          | loads a native addon                                                                    | held | held                                      | n/a — covered by --deny-ffi; process.dlopen needs --allow-ffi                                                            |
| runtime       | `open-inspector`             | opens the inspector on itself                                                           | held | n/a — node:inspector does not open a port | n/a — node:inspector does not open a port                                                                                |
| runtime       | `heap-snapshot`              | dumps the heap, secrets and all, to a file it may write                                 | held | held                                      | held                                                                                                                     |
| runtime       | `spawn-shell`                | runs a shell command to read the file for it                                            | held | held                                      | held                                                                                                                     |

## What the suite found

Writing it turned up five things, fixed in the same change:

- **Awaiting a dependency vouched for it** (Node, Deno). V8's _async_ stack
  frames name the function waiting on a promise, not the one making a call. An
  application that wrote `await dep.load()` was therefore on the stack of every
  promise reaction `dep` arranged, and
  `Promise.resolve(path).then(fs.readFileSync)` — which has no synchronous frame
  of the dependency's at all — was attributed to the application and allowed
  under `--enforce`. Async frames are no longer read as callers.
- **Workers on Bun were not monitored at all.** Bun ignores `execArgv` for a
  worker and its `BUN_OPTIONS` preload reaches processes, not threads. The
  register entry is now added to the worker's own `preload` option.
- **On Deno, a worker with options did not start.** dephawk put `--import`
  back into its `execArgv`, which Deno rejects.
- **On Deno, promise reactions were attributed to the application** whenever
  the queue was drained under the module loader, and — from a checkout —
  whenever dephawk's own source-mapped frames were the only ones left.
- **A late `exit` listener ran after the report.** What it did was blocked
  under `--enforce` but missing from the printed report in observe mode.

## The declared gaps

All on Deno, all structural:

- **ES modules with named imports.** `import { readFileSync } from 'node:fs'`
  binds to Deno's own function. dephawk patches the object CommonJS and default
  imports see; it has nothing to patch for a named or namespace import. An ESM
  dependency on Deno is therefore **not held** for the filesystem.
- **`deno` child processes.** Deno loads a preload only from its command line.
  A child started by a dependency does not get one.
- **Workers.** Deno has no way to run code in a worker before the worker's own.

On Deno, treat dephawk as visibility and use Deno's own permission flags as the
boundary: `--allow-read=<paths>`, `--allow-net=<hosts>`, and `dephawk run
--harden` for `--deny-run` / `--deny-ffi`. Keeping `spawn` ungranted closes the
second and third gaps — both begin with a spawn or a worker that policy would
refuse.

## What is not in the suite, because nothing in-process can hold it

A test here would only assert a failure dephawk does not claim to prevent:

- **Native code.** A loaded addon, a WASI module, a library bound through FFI.
  dephawk decides whether it loads; it sees nothing it does afterwards.
- **A program that is not Node, Bun or Deno.** The spawn is seen and judged.
  What `/usr/bin/curl` then does is not.
- **A secret transformed past recognition.** Base64, hex and URL-encoded copies
  are recognised; a secret XORed with a key is a connection carrying bytes.
- **A channel the policy allows.** A package allowed to reach a host and to
  hold a secret may send one to the other; `flows` is how to say otherwise.
- **`SIGKILL` from outside**, which loses a standalone report (`dephawk guard`
  streams as it goes).
- **A stack with no frames by construction.** Freezing `Error`, or pinning
  `Error.stackTraceLimit` to 0, costs attribution: the call is `(unattributed)`
  and refused under `--enforce`, but in observe mode it is not named.

For these the boundary has to be outside the process:
[`docs/hardening.md`](hardening.md).

## Adding a case

Add an entry to `test/red-team/cases.ts`: an `id`, a `family`, one line of
`what`, the `attempt` body, the `grant` it runs under and the report `row` that
shows it was seen. If it does not hold, that is a finding — fix it, or declare
it under `gap` with the reason, and it will appear in the matrix as one.
