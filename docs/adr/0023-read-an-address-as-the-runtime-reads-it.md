# 23. Read an address as the runtime reads it

- Status: accepted
- Date: 2026-12-26
- Builds on: [0020](0020-what-the-installer-may-do.md),
  [0021](0021-settle-arguments-before-judging-them.md)

## Context

A network rule names hosts: `net: { connect: ['api.example.com'] }`. What an
interceptor has in its hand is an address — the string given to `fetch`, to
`http.request`, to `new WebSocket` — and the host is read out of it by
`extractHost`, forty lines in the domain with no parser behind them.

The runtime reads the same string with a parser of its own. From the first
commit until 0.18.0 the two disagreed in one place: `extractHost` took the user
name off at the first `@` in the string and only then cut the path. An `@`
after the host is an ordinary character, so:

```js
// the policy allows this package allowed.example and nothing else
fetch('https://any.host/@allowed.example/'); // read as allowed.example
fetch('https://any.host/x?to=@allowed.example');
fetch('https://any.host\\@allowed.example/');
```

On Node the request then opens a socket, and the socket interceptor judges the
host it is really for: refused. On Bun and Deno `fetch` is native, no socket of
`node:net` carries it, and the address was the only thing judged. Under
`--enforce` a package allowed one host reached any host.

It was found from the other side. `dephawk guard --enforce pnpm install`
reported three blocked calls and left `esbuild` without its binary: pnpm
fetches `https://registry.npmjs.org/@esbuild/darwin-arm64/-/…tgz`, which read
as a host called `esbuild`, which is not a registry. npm never showed it
because npm's requests are judged at the socket, as `registry.npmjs.org:443`.

The same reading had two smaller mistakes: a scheme was looked for anywhere in
the string (`host/x?next=https://allowed.example` read as the allowed host),
and `extractPort` repeated all of it.

## Decision

**The domain reads the authority in the runtime's order.** One function,
`authorityOf`, used by `extractHost` and `extractPort`: drop tabs and line
breaks; recognise a scheme at the start only; end the authority at the first
`/`, `?`, `#` or `\`; take the user name off at the _last_ `@` inside it. For
`http`, `https`, `ws`, `wss` and `ftp`, any run of slashes either way up leads
to the host, as it does for the runtime.

**Where the text and the runtime still disagree, the interceptor asks the
runtime.** Some addresses only a full URL parser reads: `https:host` with no
slashes, a host in percent-escapes, an IPv4 address written as one number
(`http://2852039166/` is the cloud metadata service). `asTheRuntimeReads` parses the string with the runtime's `URL` —
taken when dephawk loads, before a dependency could replace it — and compares
hosts. If they differ, or the text has a backslash, tab or line break in it,
the detail becomes the parsed address: the one that connects is the one
described, judged and reported.

**Where they agree, the text is left exactly as written.** Always describing
the parsed form would have been simpler, and would have changed the detail of
ordinary calls (`https://api.example.com` becomes `https://api.example.com/`):
every recorded baseline would report new behaviour, and a SARIF fingerprint
would move. Only an address that was being misread changes.

**The string given to the runtime is not touched.** A string cannot answer
differently the second time ([ADR 0021](0021-settle-arguments-before-judging-them.md)),
so there is nothing to settle; the runtime parses what was written.

## Consequences

- Under `--enforce` on Bun and Deno, a name after an `@` no longer stands in
  for the host. Three red-team cases (`connect-host-after-at`,
  `connect-host-in-query`, `connect-host-no-slashes`) hold on all three
  runtimes, and fail on all three without the change.
- `guard --enforce` with pnpm installs scoped packages. So does anything else
  judged by a full address with an `@` in its path: a CDN's
  `…/npm/react@18.3.1/…`, an API's `/users/@me`.
- A package manager's own grant ([ADR 0020](0020-what-the-installer-may-do.md))
  could be borrowed the same way — `https://collector.example/@registry.npmjs.org/`
  read as the registry — and no longer can.
- The domain's reading is correct on its own for every form it recognises and
  fails closed for the rest: an address it cannot read comes out as itself,
  which matches no rule. The runtime's parser adds accuracy, not safety, so a
  dependency that replaces `globalThis.URL` after load gains nothing.
- A test compares `extractHost` with `new URL().hostname` over the addresses
  that were misread. A hand-written reader of something the runtime also reads
  is only right while it is checked against the runtime.

## Not covered

- **A redirect followed inside a native `fetch`** (Bun, Deno). The address
  judged was the one asked for; where the server sent the request next was not
  seen in-process. Closed the next day:
  [ADR 0024](0024-a-redirect-is-a-second-connection.md).
- **A parser that differs from the standard.** `asTheRuntimeReads` asks the
  runtime's `URL`; if a runtime's `fetch` read an address differently from its
  own `URL`, nothing here would know.
- **A relative address.** `fetch('/path')` has a host only where the runtime
  was given a base (Deno's `--location`). `globalThis.location` can be written
  by any code in the process, so it is not asked: the address is judged as the
  text it is, which names no host, and from a dependency it is refused.
