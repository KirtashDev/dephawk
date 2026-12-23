# Hardening: what each layer stops

dephawk watches JavaScript from inside the process. That is what lets it say
_which package_ did something — and it is also its limit: native code, and
anything that never passes a JavaScript function, is below it. This page is
about what to put underneath, and exactly what each layer does and does not
stop.

## The three layers

| layer                                | decides          | enforced by                     | names the package |
| ------------------------------------ | ---------------- | ------------------------------- | ----------------- |
| **dephawk policy** (`--enforce`)     | per package      | JavaScript hooks in the process | yes               |
| **runtime permissions** (`--harden`) | per process      | the runtime, in native code     | no                |
| **OS sandbox** (`--sandbox`)         | per process tree | the kernel                      | no                |

Each lower layer is coarser and harder to get around. They are complements:
dephawk is the only one that can tell `left-pad` from your own code. Only the
last one is a security boundary: the first two run inside the process they are
judging.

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

**It is a seat belt, not a boundary.** The check is made in the runtime's
native code, so nothing a dependency does to the JavaScript around it switches
it off — that much holds. But Node says of its own permission model that it
"does not provide security guarantees in the presence of malicious code"
([Node.js docs](https://nodejs.org/api/permissions.html#permission-model)):
it is built to stop trusted code doing something by accident, and its
documented limits include file descriptors that were already open and symbolic
links that lead outside what was granted. Use `--harden` to take whole classes
away cheaply; use `--sandbox`, below, when it has to hold against code that is
trying.

**Refuses**, for a sealed class, in native code and in observe mode as well:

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

## 3. The OS sandbox — `dephawk run --sandbox`

```bash
dephawk run --enforce --sandbox node server.js
dephawk guard --sandbox npm ci
```

Runs the whole process tree inside the operating system's own sandbox —
`sandbox-exec` (Seatbelt) on macOS, [bubblewrap](https://github.com/containers/bubblewrap)
on Linux — with rules **worked out from your policy**. Like `--harden`, it is
the ceiling: what no package is granted is taken away from everything.

|             | closed unless                                                                                   | then                                                                                               |
| ----------- | ----------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| **secrets** | a package's `fs.read` names it, or `--sandbox-read <path>`                                      | what was named is left open: the store if the grant covers it, one file if it names one file       |
| **network** | a package has `net.connect`, `--sandbox-connect <host>`, or the command is an install (`guard`) | **only those hosts** are reachable, through dephawk's proxy; `--sandbox-keep network` opens it all |
| **writes**  | a package's `fs.write` names the place, or `--sandbox-write <path>`, or `--sandbox-keep writes` | that path is added to the writable ones                                                            |

- **Secrets** are the places credentials live: `~/.ssh`, `~/.aws`, `~/.gnupg`,
  `~/.kube`, `~/.docker`, `~/.config/gcloud`, `~/.config/gh`, `~/.npmrc`,
  `~/.netrc`, `~/.git-credentials`, keychains and keyrings, wallets, browser
  profiles, AI assistants' directories (`~/.claude`, `~/.codex`, `~/.cursor`…),
  shell history — and the agents that would sign or decrypt for whoever asks:
  the `ssh-agent` socket, the Docker socket, on Linux the keyring and session
  bus, on macOS the keychain service itself. The list is `SECRET_STORES` in
  [`src/domain/os-sandbox.ts`](../src/domain/os-sandbox.ts).
  A grant for one file inside a store — `~/.ssh/known_hosts`,
  `~/.aws/config` — opens that file and leaves the keys beside it hidden.
- **Network** is closed by the kernel to everything but this machine. What is
  granted goes out through a proxy dephawk runs outside the sandbox — see
  [the network, by host](#the-network-by-host) below. With nothing granted, no
  connection leaves the machine and no name is resolved.
- **Writes** are confined to the project directory and temporary directories;
  for an install, the package managers' caches too. dephawk's own policy file
  and `--replay` baseline are read-only even though they sit in the project.

What it does is printed before the run, along with what was left open and
which grant opened it. A grant the kernel cannot be given exactly — `/srv/cache/tmp-*`
is the start of a name, and a sandbox is given paths — is listed as `in part`,
with what was opened for it. The home directory is never what gets opened for
one: `~/.npm*` makes `~/.npm` writable, not `~`.

### The network, by host

```bash
dephawk run --enforce --sandbox node server.js      # the hosts the policy grants
dephawk run --sandbox-connect api.example.com,*.example.net node server.js
dephawk guard --sandbox npm ci                      # the registries, and nothing else
```

```
dephawk: sandboxed by the OS (sandbox-exec) — the whole process tree, your own code included:
           network  loopback, and only api.stripe.com, *.sentry.io — through dephawk's proxy, by name
```

The kernel closes the network. dephawk — the process that started the sandbox,
and so outside it — runs a proxy on loopback that connects only to:

- every host a package is granted with `net.connect` in the policy;
- what you add for your own code with `--sandbox-connect` (which turns
  `--sandbox` on);
- for `guard`, the registries the install uses: the public ones, the ones in
  `.npmrc` / `.yarnrc.yml` and the environment, and the hosts the lockfile
  says its packages come from.

Everything in the tree gets the same list: the kernel cannot tell packages
apart, so what it enforces is the union. **Which package** may reach which host
is still dephawk's policy, and still reported per package — the two layers
answer different questions, and now both answer "which host".

How a connection gets to the proxy:

- **JavaScript** (Node, Bun, Deno — `http`, `https`, `fetch`, `net`, `tls`,
  WebSockets, a database driver): dephawk takes the connection there itself.
  Nothing to configure, no proxy support needed in the library, and the report
  names the real host and the package that asked, not the proxy.
- **Everything else** (`curl`, `git`, a Python script, a native addon that
  honours `HTTPS_PROXY`): through the standard proxy variables, set for the
  tree.
- **A program that connects on its own and ignores them:** refused by the
  kernel. That is the guarantee — the only way out is the proxy, and the proxy
  only goes where it was told.

The proxy decides on the **name**, resolves it once, and connects to the
address it resolved — so the name that was judged is the one that is reached.
A granted name that resolves to a private or link-local address (`169.254.169.254`,
`10.0.0.5`) is refused: that is the shape of a DNS rebinding. To say a name
really is internal, pin it: `--sandbox-connect db.internal=10.0.0.5`.

A refusal reads like one, in the program that asked:

```
Error: connect EPERM evil.example:443 — dephawk sandbox: evil.example is not among the hosts
this run may reach (grant it with net.connect in the policy, or --sandbox-connect evil.example)
```

and the run ends with what was reached and what was not:

```
dephawk: sandbox network — reached registry.npmjs.org ×212
dephawk: sandbox network — REFUSED evil.example:443 ×1: evil.example is not among the hosts this run may reach
```

If the machine itself needs a proxy to get out (`HTTPS_PROXY=http://proxy.corp:3128`),
dephawk's proxy goes out through it. A SOCKS or HTTPS upstream is not
supported: `--sandbox` says so and does not start.

**What this does not do** — each of these is a limit, not a hole in the list:

- **It does not look inside TLS.** The proxy sees `CONNECT api.example.com:443`
  and nothing after. A granted host that is a shared front (a CDN, a cloud
  storage endpoint, `api.github.com`) can carry data to an account that is not
  yours. Grant narrow hosts.
- **DNS is the proxy's.** Inside the sandbox no name resolves. Code that
  resolves for itself and connects by address (`dns.resolveSrv` for
  `mongodb+srv://`, a custom resolver) gets nothing: grant the addresses, or
  keep the network.
- **No UDP**, so no QUIC/HTTP3 and no DNS tunnel either.
- **Loopback stays open on macOS** — including the proxy's own port, to every
  process on the machine while the run lasts. It reaches only the hosts
  listed.
- **Proxies configured in `.npmrc`** (`proxy=`, `https-proxy=`) are not read;
  the environment's are.
- **Bun and Deno see the proxy variables** (their `fetch` needs them). On Node
  they are hidden from the process and handed only to its children, so a
  library does not start talking to the proxy by hand.

**Stops**, in observe mode as well, and whatever does the asking — JavaScript,
a native addon, a spawned `cat` or `curl`, a route dephawk has no hook on:

- reading or writing a hidden store, including through a symlink (the kernel
  checks the file a path resolves to);
- connecting anywhere but this machine and the hosts that were granted —
  whether by `fetch`, a raw socket, a native addon or `curl`;
- writing outside the writable directories — a `~/.zshrc` line, a
  `LaunchAgent`, a planted binary on `PATH`;
- rewriting dephawk's policy for the next run.

dephawk still sees the attempt and still names the package. The two answer
different questions: the sandbox decides whether it happens, dephawk says who
tried.

**Does not stop:**

- **Reads of anything not on the list.** Reading is closed for credential
  stores, not opened for an allowlist: your source, the project's own `.env`,
  the rest of your home directory are readable. Those are a per-package
  question, and dephawk's.
- **One package using another's host.** The list of hosts is the union of
  every grant, for the whole tree. That `pg` may reach the database does not
  stop `left-pad` reaching it at the kernel layer; dephawk's policy does that,
  per package, in JavaScript.
- **Other processes' files through `/proc`**, on a Linux where the sandbox
  cannot have a process namespace of its own (inside most containers). Where
  it can, it does; where it cannot, the notice says so.
- **Typing into the terminal it shares** (`TIOCSTI`), on Linux kernels before
  6.2 or with `dev.tty.legacy_tiocsti=1`. A CI job has no terminal.
- **Abstract unix sockets on Linux when the network is kept** — the session
  bus, a keyring daemon: they are names, not files, and cannot be hidden by
  path. The notice lists them.
- **What is on loopback.** A database or a Docker API listening on
  `127.0.0.1` is reachable on macOS. (On Linux the sandbox gets a loopback of
  its own, so those are _not_ reachable — which closes it, and breaks a test
  suite that needs them: `--sandbox-keep network`.)
- **Writes inside the project.** `node_modules`, `.git/hooks`,
  `package.json`: dephawk's policy covers those per package.
- **Secrets already in the environment.** `--sandbox` does not strip
  variables; dephawk's `env` rules are per package.
- **Windows**, where there is neither tool. `--sandbox` refuses to run rather
  than run unconfined.

It never falls back. If the sandbox cannot be made — bubblewrap not installed,
user namespaces disabled, or dephawk itself already running inside a sandbox
that forbids another — the command is not run.

**Platform notes.**

- _macOS._ `sandbox-exec` ships with the system. Apple marks the command
  deprecated and still builds its own sandboxing on the same kernel facility;
  browsers and build tools rely on it. If Apple removes it, `--sandbox` will
  say so and stop.
- _Linux._ Needs `bwrap` (`apt install bubblewrap`, `dnf install bubblewrap`)
  and unprivileged user namespaces. Ubuntu 24.04 restricts those through
  AppArmor; inside most containers they are off. `dephawk run --sandbox true`
  tells you in one line whether it works where you are.
- _The system certificate store on macOS is the keychain._ With the keychain
  hidden, `NODE_USE_SYSTEM_CA` and `--use-system-ca` in `NODE_OPTIONS` are
  withdrawn for the run, and the notice says so — Node 22 aborts at start-up
  otherwise. Node's bundled certificates still apply; `curl` and `git` over
  HTTPS are unaffected. If you need the system store (a corporate proxy's
  root), `--sandbox-read ~/Library/Keychains` keeps the keychain open.
- A store that does not exist cannot be covered on Linux (there is nothing to
  mount over). With writes confined it cannot be created either.

### What still needs something outside

| to guarantee                                       | use                                                                  | what it gives up                                     |
| -------------------------------------------------- | -------------------------------------------------------------------- | ---------------------------------------------------- |
| a look inside TLS, or egress rules for UDP         | a container or VM with no route out but an inspecting egress proxy   | per-package detail: the proxy sees the process       |
| no new programs, no privilege, a syscall allowlist | `--cap-drop ALL --security-opt no-new-privileges`, a seccomp profile | —                                                    |
| a record of what native code did                   | an eBPF or ptrace observer (Falco, Tetragon, `strace -f`)            | attribution: it sees syscalls of a pid, not packages |
| isolation from the kernel itself                   | a VM (Firecracker, gVisor)                                           | startup time                                         |

The halves fit: the kernel layer makes the guarantee, and dephawk says who was
responsible when the guarantee was tested.

## What nothing here does

- Tell you that a package granted a capability used it honestly. A package
  allowed to reach `api.stripe.com` can send your Stripe key there.
- Stop a secret leaving through a channel you allowed, in a form nobody
  recognises.
- Replace reading what you install.
