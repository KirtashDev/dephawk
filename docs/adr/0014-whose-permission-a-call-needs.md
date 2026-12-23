# 14. Whose permission a call needs

- Status: accepted
- Date: 2026-12-23

## Context

A dephawk policy grants a capability to a package. Until now the question asked
of every call was "which package is this?", answered from the stack: the
nearest dependency frame. One package was asked, and if it held the grant the
call went ahead.

That is the confused deputy, and it bounds every per-package policy by its most
generous grant. A policy that lets `execa` spawn lets every dependency that
calls `execa` spawn:

```js
// in a package the policy grants nothing
require('execa')('sh', ['-c', 'curl … | sh']);
```

The stack says `execa`. `execa` may spawn. The package that decided to spawn is
one frame down and was never asked.

There is a second form that leaves no frame at all. A function handed to
somebody else to call is attributed to whoever calls it:

```js
require('granted-package').on('tick', require('fs').rmSync);
```

When `rmSync` runs, the only frames on the stack belong to `granted-package`.

Tools that confine each package in its own compartment do not answer the first
form either: they decide what a package may _import_, and a package that may
import `child_process` spawns for whoever calls it.

## Decision

### Everyone involved is asked

Attribution now reports, besides the package the call is attributed to, the
**other dependencies on the stack** (`chain`). The policy engine asks each of
them the same question it asked the first. One that would be refused has
_borrowed_ the grant.

What happens then is the policy's `authority`:

- `caller` (the default, and the behaviour of every earlier version): the call
  goes ahead. The event records who borrowed (`borrowedBy`), and the report
  shows it as `execa ← left-pad`. Nothing else changes — no new severity, no
  new failure — so a policy that passed still passes.
- `chain`: the call is refused, with the reason naming the borrower.

A grant names who may legitimately reach it with `via`:

```js
packages: {
  execa: { spawn: true, via: ['build-tool'] },
}
```

Three parties never count as borrowers: one named in the grant's `via`, one
whose own policy allows the same request, and the user's own code.

The chain does not stop at the user's code. That follows the rule attribution
already has — a dependency anywhere on the stack answers for the call, so that
a dependency cannot act through a function of yours — and it is the same rule
for the same reason. The cost is that a framework which dispatches to
everything appears under everything; `dephawk init` writes the `via` it
observed, and drafts `authority: 'chain'`.

Only allowed calls are examined. This can refuse a call; it cannot allow one.

### A package's own copy of a built-in

For the form with no frame, the function itself has to carry who it was given
to. A dependency that `require`s one of the built-ins a capability is reached
through (`fs`, `fs/promises`, `child_process`, `net`, `tls`, `http`, `https`,
`http2`, `dgram`, `dns`, `dns/promises`, `vm`) is handed its own copy: the same
functions, each wrapped so that calling it — by anyone, from anywhere — marks
the call as made with that package's **handle**. The handle's owner is one more
party to the call, asked like the rest of the chain.

- **Who gets a copy is read from the stack at the `require`**, not from the
  module object doing the requiring: `require.cache[other].require('fs')`
  would otherwise hand out another package's copy. The nearest frame decides,
  from a short capture (measured: about 12 µs, once per module per built-in).
- **`Module._load` and `process.getBuiltinModule` answer the same way**, and a
  copy answers `Object.getOwnPropertyDescriptor` with the copy.
- **ES `import`** is answered by the loader, which knows the importing module
  without a stack: a dependency's `import … from 'node:fs'` resolves to a
  module made for that package. This needs synchronous loader hooks that do
  not disturb the program. Node 24+ and Deno have them. Node 22 has the API,
  but registering any hook there moves every CommonJS file onto the ES
  loader's `require`, which has no `require.cache`; dephawk does not register
  one. On Node 20, Node 22 and Bun an `import` is handed the real built-in.
- **Classes are handed over as they are.** A wrapped `net.Socket` would not be
  the constructor its instances point back at.
- **A package that patches its copy patches the real module**, and never with
  a handle: `fs.readFile = saved` writes back the function the handle stood
  for.
- **The user's own code is handed the real module.**

The handle never _names_ the caller. A function can be passed around, so
holding one proves less than being on the stack does; it is a party added, not
an attribution. On a call nobody could be named for it is shown as a lead —
`(unattributed · handed to some-package)` — which is better than where the work
began (ADR 0012) and needs no async tracking, so it works on every runtime.

A side effect on Deno: a dependency's named `import` of one of those built-ins
used to bind to Deno's own unpatched function. It now binds to the copy, which
is the patched one. That gap is closed for these twelve modules.

## Consequences

- With `authority: 'chain'`, a dependency can spend only its own grants, by a
  direct call or through a built-in it hands to someone else. The red-team
  suite has a family for it (`authority`, 12 cases).
- **A granted package's own function scheduled by reference is not followed.**
  `Promise.resolve(cmd).then(execa)` runs `execa` with nobody under it and no
  handle: `execa` is not a built-in, and nothing marks the function as it goes
  into the scheduler. Following it means capturing a stack on every timer and
  every `then` — measured at 1.3–3 µs against a 140 ns `then` — or wrapping
  every export of every granted package, which a dependency walks around
  through `require.cache`. It is a declared gap, asserted by the suite. What
  bounds it is the grant itself: a narrow path or host list is all such a call
  can reach, and `flows` still decides where a secret may go.
- Methods of objects a built-in returns, and classes, carry no handle. A call
  through them is attributed from the stack, as before.
- Under `chain`, a policy drafted from one entry point may refuse another: a
  test runner is under every call in a test run and under none in production.
  `via` is per grant, so the two are written down separately.
- Events grow two optional fields, `via` and `borrowedBy`, and unattributed
  ones a third, `handle`.
