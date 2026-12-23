# 9. Secret fingerprints, `data.egress`, and `flows`

- Status: accepted
- Date: 2026-12-23
- Follows: [ADR 0004](0004-async-attribution-and-unknown-origin.md),
  [ADR 0008](0008-interceptor-surfaces-and-teardown.md)

## Context

Every capability dephawk judged was judged alone. `env.read NPM_TOKEN` is one
decision, `net.connect registry.npmjs.org` another, and a policy that allows
both — as it must, for a package whose job is to publish — also allows the same
package to send that token anywhere else it may connect to. The one attempt to
join them, `detectExfilChains`, is a temporal coincidence: this package read a
secret and later reached the network. It is right about real stealers and it
cannot tell them from a client that reads its key and calls its own API.

The question a user actually has is narrower and answerable: **did this secret
leave, and to where?** Answering it means looking at what is written, not at
which functions were called.

## Decision

### 1. Fingerprints, not values

dephawk keeps a `FingerprintIndex` of the secrets the process holds, and scans
outbound data against it. The index never stores a secret or any part of one:

- Each secret is cut into 12-byte windows, one every 4 bytes plus the last, and
  each window is kept as two independent 32-bit polynomial hashes. Any 15
  consecutive bytes of a secret therefore contain a registered window.
- The same is done for the forms a secret takes in transit without anyone
  trying to hide it: base64 at each of its three alignments (and the URL-safe
  alphabet), base32 at each of its five, hex in both cases, and
  percent-encoding.
- A scan tests one 4-byte block per position against a bitmap of the blocks
  that occur in any registered window, and skips nine bytes at a time when the
  block is unknown. Only where a block is known is a window hashed and looked
  up. Unrelated data is mostly never read: about 0.4 ns per byte on Node 24
  with an ordinary CI environment registered, and nothing allocated unless
  something matches.
- A stream keeps the last 11 bytes it carried, so a secret split across two
  writes to the same socket is found on the write that completes a window.

The hashes are **not keyed**. A keyed hash would stop someone who obtained the
table from confirming a guess — but the table lives in the process whose
environment holds the values themselves, and a 12-byte window of a 40-character
random token is not guessable either way. What matters is that a heap snapshot,
a core dump or a bug in dephawk cannot spill a secret that dephawk copied, and
it cannot: there is no copy.

Only the high-entropy part of a value is fingerprinted. A known prefix
(`ghp_`, `npm_`, `sk-`…) is stripped, since twelve bytes that start with it
would match every other token of that kind; a JWT contributes its signature; a
PEM block loses its preamble; a connection string contributes its password.
Values that are short, low in variety, or contain whitespace are not registered
at all.

### 2. Where secrets are learned

- **The environment at startup** — every variable whose name is secret-shaped,
  read from the real `process.env` before the proxy goes on.
- **Assignments to `process.env`** afterwards.
- **Sensitive files a read of which was allowed** — `.npmrc`, `.env`, a
  credentials file. dephawk reads the file itself (up to 1 MiB, once per
  `mtime:size`), extracts the token-shaped parts, and forgets the text.

A secret dephawk never saw enter the process — typed at a prompt, fetched from a
vault over the network, derived — is not in the index and is not found.

### 3. One sink: the stream

`net.Socket.prototype._write` and `_writev` are hooked. Everything Node sends
over TCP, TLS (as plaintext, before encryption), a pipe, or standard output
passes through one of the two, whichever API sat on top: `write`, `end(data)`,
writes queued before the connection opened, corked writes,
`Writable.prototype.write.call`, `http`/`https` headers and bodies, and `fetch`
through undici. That holds on Node, and on Bun and Deno for everything their
`node:` compatibility layer carries.

A refused write fails through the stream's own callback: the socket is
destroyed with the error and nothing is sent. A refused write to standard output
is dropped and the stream left usable, because killing `stdout` over one line is
a worse outcome than losing the line.

Hostnames are a second, smaller sink: a name that passes `net.resolve` is
scanned with its dots removed and in both cases, which is where hex and base32
tunnelling end up.

### 4. A capability with two ends

A match is recorded as a thirteenth capability, `data.egress`, whose detail is
the flow — `env:NPM_TOKEN → registry.npmjs.org:443`,
`file:/home/ci/.npmrc → dns://6e706d5f….evil.example`, `env:API_KEY → stdout`.
Names and paths only; the value appears nowhere, in any report format.

One event per secret per connection. A baseline (`--record`) keeps the flow as
secret → host, without the port, so a re-run over a new connection is not a new
behaviour and a new destination is.

### 5. `flows` in the policy

```js
packages: {
  'publish-helper': {
    env: ['NPM_TOKEN'],
    net: { connect: ['registry.npmjs.org', 'api.github.com'] },
    flows: { 'env:NPM_TOKEN': ['registry.npmjs.org'] },
  },
}
```

A key names what is leaving (`env:NAME`, `file:<path pattern>`, `env:*`,
`file:*`, `*`), its value where that may go (host patterns, or `stdout`,
`stderr`, `pipe`). The first matching key decides, so an empty list is a
prohibition. Without a matching key the flow is allowed when the destination is
local, or when the host is one the package may connect to **and** the secret is
one the package may read. The application's own flows are always allowed.
`dephawk init` drafts the block from what a run did and marks it for review.

A flow is a fact, and recording it claims nothing more: an SDK sending its key
to its vendor is a flow. The named technique `secret-egress` is kept for the
destinations that settle the question without knowing what the user intended —
a secret packed into the labels of a DNS query, or sent to a public dead drop
(a paste, webhook or tunnel endpoint) — by a dependency or by nobody
identifiable. Calling every flow an attack would have been wrong most of the
times it was said, and a banner that is usually wrong stops being read.

### 6. Attributing a write

By the time bytes are written, the code that decided to send them has usually
returned: the write happens in the socket's connect callback, or in a stream
`_write` reached from the event loop. The stack names nobody, or names only the
application.

So the interceptors that see the earlier moments keep their stacks, and the
egress hook offers them to the attributor as _causes_, most specific first: who
created the request this socket is carrying, who opened the socket, who last
dialled this host. The live stack wins whenever it names a dependency. Otherwise
the scheduling stack and then the causes are asked, and the first that names
anyone decides.

## Consequences

- **A cause can grant trust as well as blame.** Bytes written from an
  unattributable callback to a socket the application opened are attributed to
  the application, and the application's flows are allowed. A dependency that
  obtains an application-owned socket and writes to it with none of its own
  frames on the stack is therefore not caught by `data.egress`. It needed a
  reference to that socket and a way to run with an empty stack, each of which
  is separately watched; this is accepted rather than solved.
- **An application-only live stack gives way to a dependency cause.** On Deno,
  resuming after an `await` inside a dependency leaves only the application's
  async frames. Without this rule every flow there read `(your code)`.
- **Scanning is on whenever a secret is registered**, in observe and enforce
  alike. In a process with no secret-shaped environment and no credentials file
  read, the hook is a single comparison per write.
- **The index is per process.** A child or worker rebuilds it from the
  environment it inherits. A secret the parent learned from a file is unknown to
  a child that never read the file. Sharing the table across processes would
  need a file or a pipe that is itself a target, and the inherited environment
  covers the case that matters.
- **The stream is the writer's, so little read off it is believed.** The
  destination is what dephawk saw the socket being connected to, before
  anything the socket says about itself: a connected socket with `_isStdio`
  set on it is still named by its target, not waved through as `stdout`. And a
  write made from _inside_ a judgement — from a getter planted on the stream
  dephawk is reading, or a reporter that ships events over the network — is
  scanned like any other. Only the nesting is bounded, and at the bound the
  write is refused rather than passed.
- **Order of installation is load-bearing.** The egress interceptor is installed
  before the `process.env` proxy so that seeding reads the real environment
  without recording itself.

## What this does not see

Said plainly, because a detector that is right when it speaks is only useful if
its silence is not mistaken for an all-clear.

- **Any transform not in the list.** XOR with a constant, a reversed string, a
  custom alphabet, compression, encryption, a hash of the secret, base64 of
  base64. Each defeats it completely, and each costs an attacker one line. What
  the list covers is the secret sent as it is or as an HTTP client, a logger or
  a lazy stealer would encode it — the published 2025-26 payloads did exactly
  that.
- **Pieces shorter than 15 bytes interleaved with other data**, or sent over
  different connections, or to different hostnames.
- **A write made on the handle underneath the stream.** `socket._handle` is the
  native object `_write` itself calls, and its write methods are reachable
  from JavaScript. Hooking at that level — which would also bring in HTTP/2,
  whose streams share the same native interface — is the next layer's first
  job. Until then this is a ten-line way past, for code that knows to look.
- **Sinks other than a Node stream.** HTTP/2 (framed in C++), UDP, Bun's and
  Deno's native `fetch` and `WebSocket`, Bun's and Deno's standard output, a
  write to a file another process later uploads, a child process given the
  secret as an argument or in its environment. Several of these are the next
  layer's work; the last two are `process.spawn` and `fs.write` decisions today,
  not flow decisions.
- **Anything native code sends.** As everywhere else in dephawk.

`detectExfilChains` stays, for exactly these cases: when the data cannot be
read, "read a secret, then reached the network" is still worth a line in the
report.

## Not done

**Taint tracking through values** — following the string itself through
concatenation, `Buffer.from`, `zlib`, `crypto`. In JavaScript that means
wrapping or tagging primitives, which either changes program behaviour or
misses every copy made by the engine. Fingerprinting the bytes at the sink gets
the same answer for the encodings that survive it, with no effect on the program
in between. Treating `zlib` and `crypto` calls as transforms — recognising a
secret going _into_ one — is cheap and is planned with the deeper network layer.

**Blocking by default.** A flow is refused under `--enforce` when policy says
so, like every other capability. A detector with this much certainty tempts one
to refuse it in observe mode too; observe means observe.
