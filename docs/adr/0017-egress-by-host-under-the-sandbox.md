# 17. Egress by host, under the sandbox

- Status: accepted
- Date: 2026-12-23
- Amends: [0016](0016-an-os-sandbox-set-from-the-policy.md)

## Context

ADR 0016 gave the sandbox two positions for the network: closed, or open. It
was open as soon as one package was granted one host, and open for every
install — because Seatbelt and bubblewrap do not filter by host name, and a
kernel cannot tell packages apart. So the two commands people most want
confined, `guard npm ci` and a server that talks to three APIs, ran with the
network open, and "which host" was decided only in JavaScript, where native
code and a spawned `curl` do not ask.

That was the one thing a comparable tool did that dephawk did not: a CI agent
such as Harden-Runner restricts a job to named hosts below the process.

## Decision

**The kernel keeps the network closed. A proxy that dephawk runs outside the
sandbox is the only way out, and it goes only where the policy says.**

- `SandboxPlan.network` gains a third value, `hosts`. It is chosen whenever
  anything is granted: a package's `net.connect`, `--sandbox-connect`, or — for
  an install — the registries (public, configured, and named in the lockfile).
  `open` is now only `--sandbox-keep network`.
- The proxy is an HTTP proxy (`CONNECT`, absolute-form requests, upgrades) in
  the dephawk process that started the sandbox. It decides on the **name**,
  resolves it once, and connects to the address it resolved. A granted name
  that resolves to a private address is refused unless it is pinned
  (`host=address`): the name was vetted, so the address must be the name's.
- **JavaScript is taken to the proxy by dephawk, not by configuration.**
  `Socket.prototype.connect` — already patched to report connections — sends a
  non-loopback connection to the proxy and writes a one-line `CONNECT` first;
  `tls.connect` is given a socket that has already been through it. `http`,
  `https`, `fetch`, WebSockets and database drivers therefore work with no
  proxy support of their own, and the report keeps the real host and the
  package that asked. Programs dephawk is not inside get the standard proxy
  variables.
- On Linux the sandbox has its own network namespace, so a loopback port
  outside is not reachable from inside. The proxy listens on a unix socket in
  a directory the sandbox can see, and a small bridge (`dist/egress-bridge.js`)
  runs inside the sandbox in front of the command: it listens on the
  sandbox's loopback and relays to the socket.
- On Node, the proxy variables are removed from the process's own environment
  and handed to its children. A library that reads `HTTPS_PROXY` would
  otherwise connect to the proxy by hand, and the report would say "connected
  to 127.0.0.1" under the wrong package.

## Consequences

- An install is confined to its registries, at the kernel, without the user
  writing a list. A package that phones home during `npm ci` is refused and
  named in the summary, whether it used `fetch` or a compiled binary.
- The per-package question is unchanged and still in JavaScript: the kernel's
  list is the union. This ADR closes "any host", not "another package's host".
- It is a proxy on names, not an inspector: TLS is opaque to it, a granted
  shared front is a way out, DNS happens outside the sandbox, UDP does not
  pass. These are written down in `docs/hardening.md` as limits.
- A program that neither is JavaScript nor honours proxy variables loses the
  network. That is the guarantee working; `--sandbox-keep network` is the way
  back, and it is said in the refusal.
- One more thing can fail at start-up — a proxy that cannot listen, an
  upstream proxy dephawk cannot speak to. As with the sandbox itself, the
  command is then not run.

## Alternatives considered

- **Filter by address in the sandbox profile.** Seatbelt can match an IP and a
  port; bubblewrap cannot filter at all. Addresses are not what a policy
  names, and a CDN's change daily.
- **Proxy variables only.** No code in the runtime. But Node's `http` ignores
  them unless told otherwise, `net` and `tls` always do, and every database
  driver would break — and a library that did honour them would be reported
  as connecting to loopback.
- **A transparent proxy** (redirecting every connection at the network layer).
  Needs privilege on both systems, which is what `--sandbox` avoids.
- **Intercepting TLS.** A dephawk certificate authority in every trust store of
  every runtime in the tree. A much larger thing to get wrong than what it
  would add.
