# 13. A runtime ceiling under the policy

- Status: accepted
- Date: 2026-12-23

## Context

Every decision dephawk makes is made in JavaScript, in the process it is
judging. That is the source of attribution and of the standing limit in every
ADR so far: native code is below it.

Node (22.13+) and Deno have permission systems enforced in the runtime's native
code. They are per process — they know nothing of packages — which is why
dephawk exists; but for the same reason nothing a dependency does to the
JavaScript around it affects them.

## Decision

`dephawk run --harden` derives a **process ceiling** from the policy and applies
it as the runtime's own flags.

- **What is sealed is what the policy grants to nobody.** A per-process
  mechanism can only be told what no caller may do. `spawn` is sealed when no
  package (nor `default`) has `spawn: true`; `native` likewise; the inspector
  always, since no policy grants one.
- **The application's own code is under the ceiling.** There is no way to
  exempt it — the runtime cannot tell callers apart — and that is said at
  start, on stderr, with the escape hatch (`--harden-keep`).
- **Opt-in, and loud when it cannot be done.** A Node too old for the
  permission model, or Bun, is refused with an explanation. Hardening that
  silently did nothing would be worse than none.
- **Filesystem and network stay open at this layer.** Which paths and hosts is
  a per-package question. Sealing them per process would mean computing a
  union the application's own needs are not part of.
- **The flags are part of what a child must carry.** They live in
  `NODE_OPTIONS`; the code that puts `--import` back into a child started with
  a stripped environment now puts them back too.

## Consequences

- Under the permission model `process.binding` is refused to dephawk as well.
  The native handle hooks of ADR 0010 are now taken, when it is, from the
  process's own output streams (TCP, pipes and terminals share the prototype
  that carries the write methods), from the first TLS handle as it is created,
  and from a datagram socket made and closed for the purpose. Found by running
  `doctor` under `--permission`: 5 of 19 egress hooks were in place before, 13
  after, with TLS's six adopted on first use.
- A hardened run refuses in observe mode. That is deliberate — the flags are
  the user's explicit request — and the report still shows the attempt, by
  package.
- With `spawn` kept, a child can ask for more than its parent has. Recorded,
  not prevented; `docs/hardening.md` says so.

## Not done

- **Sealing the filesystem or network per process** (`--allow-fs-read=<paths>`,
  Deno's `--allow-net=<hosts>`). Derivable from policy only as a union over
  packages, and wrong for the application's own code, which policy does not
  describe.
- **An OS sandbox of dephawk's own.** `docs/hardening.md` lists what to put
  around the process and what each choice gives up. A sandbox is a different
  product, with a different failure mode when it is wrong.
  _Revisited in [ADR 0016](0016-an-os-sandbox-set-from-the-policy.md): built,
  as `--sandbox`._

## Correction (0.17)

This ADR, and the documentation written from it, said the runtime "refuses in
native code" and left it there. That describes where the check runs, not what
it withstands. Node's documentation is explicit that its permission model
"does not provide security guarantees in the presence of malicious code", and
lists existing file descriptors and symbolic links among its limits. `--harden`
is a cheap way to take whole classes away from a process; it is not a security
boundary. `docs/hardening.md` now says so, and ADR 0016 adds the layer that
is.
