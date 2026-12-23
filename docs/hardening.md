# Hardening: what each layer stops

dephawk watches JavaScript from inside the process. That is what lets it say
_which package_ did something — and it is also its limit: native code, and
anything that never passes a JavaScript function, is below it. This page is
about what to put underneath, and exactly what each layer does and does not
stop.

## The three layers

| layer                                 | decides          | enforced by                     | names the package |
| ------------------------------------- | ---------------- | ------------------------------- | ----------------- |
| **dephawk policy** (`--enforce`)      | per package      | JavaScript hooks in the process | yes               |
| **runtime permissions** (`--harden`)  | per process      | the runtime, in native code     | no                |
| **OS isolation** (container, sandbox) | per process tree | the kernel                      | no                |

Each lower layer is coarser and harder to get around. They are complements:
dephawk is the only one that can tell `left-pad` from your own code, and the
only one that cannot be trusted to hold against native code.

## 1. dephawk policy

Per package, per capability, with detail: this package may read these paths,
connect to these hosts, send this secret there.

**Stops** (under `--enforce`): any of the 13 capability classes reached through
JavaScript by a package the policy does not allow — including the routes
around the obvious API that each release closes (see the CHANGELOG).

**Does not stop:**

- **Native code.** A loaded addon, a WASI module with a preopened directory, a
  library bound through `bun:ffi`: dephawk decides whether it _loads_, and sees
  nothing it does afterwards.
- **A process it is not in.** A spawned program that is not Node, Bun or Deno.
- **What is transformed past recognition.** A secret XORed before it is sent is
  not recognised as that secret; the connection still is a connection.
- **An end it cannot see coming.** `SIGKILL` from outside loses a standalone
  report (`dephawk guard` streams as it goes).

## 2. Runtime permissions — `dephawk run --harden`

```bash
dephawk run --enforce --harden node server.js
```

Turns on the runtime's own permission system for the classes **your policy
grants to no package**:

| class       | sealed when                   | Node flag withheld                        | Deno flag added |
| ----------- | ----------------------------- | ----------------------------------------- | --------------- |
| `spawn`     | no package has `spawn: true`  | `--allow-child-process`, `--allow-worker` | `--deny-run`    |
| `native`    | no package has `native: true` | `--allow-addons`, `--allow-wasi`          | `--deny-ffi`    |
| `inspector` | always, unless kept           | `--allow-inspector` (Node 24+)            | —               |

A runtime permission is per process: it cannot tell callers apart. So a class
one package is granted stays open to the process at this layer (and is still
decided per package by dephawk above it), and a sealed class is sealed for
**your own code too**. If your application itself spawns or loads an addon:

```bash
dephawk run --harden-keep spawn,native node build.js
```

**Stops**, for a sealed class, in native code and in observe mode as well:

- child processes and `process.execve`, worker threads, native addons, WASI;
- `process.binding()` — refused to everyone once the permission model is on,
  which removes the lowest route to raw sockets, pipes and spawn from
  JavaScript;
- the inspector (Node 24+), whichever way it is opened.

**Does not stop:**

- **Filesystem and network.** Left open at this layer on purpose
  (`--allow-fs-read=*`, `--allow-fs-write=*`, `--allow-net`): which paths and
  hosts is a per-package question, and dephawk's to answer.
- **A child asking for more.** With `spawn` kept, a child process is a new
  program. dephawk puts the permission flags back into any child started
  without them, but a child started as `node --allow-addons x.js` gets what it
  asks for. The spawn — arguments included — is in the report.
- **Bun**, which has no permission system. `--harden` refuses to run rather
  than pretend.

Needs Node 22.13 or later. The flags travel in `NODE_OPTIONS`, so they apply to
every Node process in the tree — including `npm` itself: `dephawk run --harden
npm test` with `spawn` sealed cannot start your tests. Harden the program, not
the package manager.

Under the permission model dephawk cannot use `process.binding` either. It
takes the native handle prototypes it hooks from the process's own output
streams instead; if both `stdout` and `stderr` are redirected to files, writes
are read at the stream rather than at the handle.

## 3. OS isolation

For what must hold against native code, the boundary has to be outside the
process. dephawk does not ship one; any of these goes around it.

| to guarantee                                   | use                                                                                                                             | what it gives up                                     |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------- |
| nothing leaves except to named hosts           | a container or VM with no route out but an allowlisting egress proxy                                                            | per-package detail: the proxy sees the process       |
| nothing leaves at all (install, build, tests)  | `docker run --network none`, `bwrap --unshare-net`, `unshare -n`                                                                | anything that needs the network                      |
| nothing outside the project is read or written | a read-only root with the project and a tmpfs mounted in (`docker run --read-only`, `bwrap --ro-bind / / --bind "$PWD" "$PWD"`) | tools that write to `$HOME`                          |
| no new programs, no privilege                  | `--cap-drop ALL --security-opt no-new-privileges`, a seccomp profile                                                            | —                                                    |
| a record of what native code did               | an eBPF or ptrace observer (Falco, Tetragon, `strace -f`)                                                                       | attribution: it sees syscalls of a pid, not packages |

`sandbox-exec` on macOS and Landlock on Linux can do the filesystem rows
without a container.

The two halves fit: the kernel layer makes the guarantee, and dephawk says who
was responsible when the guarantee was tested. In CI, run the install step with
no network beyond the registry and `dephawk guard` on top — a blocked
connection then comes with a package name.

## What nothing here does

- Tell you that a package granted a capability used it honestly. A package
  allowed to reach `api.stripe.com` can send your Stripe key there.
- Stop a secret leaving through a channel you allowed, in a form nobody
  recognises.
- Replace reading what you install.
