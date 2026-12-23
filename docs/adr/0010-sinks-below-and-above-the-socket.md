# 10. Sinks below and above the socket

- Status: accepted
- Date: 2026-12-23
- Follows: [ADR 0009](0009-secret-fingerprints-and-flows.md)

## Context

ADR 0009 put one hook where every `node:net` write passes —
`net.Socket.prototype._write` — and listed what that could not see. Three of
those gaps were not limits of the idea, only of where the hook sat.

**Below it.** `socket._handle` is the native object `_write` itself calls. Its
six write methods are reachable from JavaScript, and
`socket._handle.writeUtf8String({}, data)` sends `data` without passing any
stream method. Reproduced against the previous commit on Node 20, 22 and 24:
the secret arrived and no flow was recorded.

**Between the scan and the send.** A write made before a socket has connected
is held by `net` — the same `Buffer` object, not a copy — until it has. The scan
ran when `_write` was called; the bytes that went out were whatever the buffer
held a tick later.

**Above it.** HTTP/2 compresses its headers and has its frames written by
native code. A `WebSocket` client XOR-masks every frame with a random key, as
the protocol requires. On Bun and Deno `fetch` and `WebSocket` are native and
end in no JavaScript write at all. In each case the socket carries the secret
in a form the scan cannot recognise, or carries nothing the scan can read.

## Decision

### 1. On Node, scan at the native handle

`LibuvStreamWrap.prototype` (shared by TCP, pipes and terminals) and
`TLSWrap.prototype` are hooked: `writeBuffer`, `writev` and the four string
writes. The classes are taken from `process.binding` once, at install — through
a reference kept from before the binding interceptor replaces it, and with the
deprecation warning suppressed for that one call. Eagerly, because a wrapper
installed after someone else has kept the original is no hook at all, and a
handle prototype is reachable from `process.stdout._handle` the moment any code
runs.

Where every write method a handle answers to is one of these wrappers, the
stream-level hook does not scan: the handle hook sees the same data later and
closer to the wire, which is what closes the queued-buffer gap. A handle with a
method planted on it is not treated as covered — the stream is scanned where it
is, and the planted method still has to call a wrapper to send anything.

A refused native write returns an errno and sets the request's `error` text.
`net` turns that into a failed write and a destroyed socket through the same
path a real failure takes, so nothing about refusal had to be invented.

`UDP.prototype.send` and `send6` are hooked the same way. Datagrams were not
scanned at all before.

### 2. A handle is named by what dephawk saw, then by what native code says

The stream belongs to whoever is writing to it, so nothing read off it is
trusted to say where the bytes go:

1. **What the handle was connected to**, recorded when `connect` returned and
   never replaced. A second `connect` on a handle that already has a name does
   not rename it. A TLS session layered over a connected socket (STARTTLS, a
   proxy tunnel) inherits the name of the handle it wraps, at the moment it is
   created.
2. **What native accessors report**, called through references taken at install
   rather than looked up on the object: `getpeername` succeeds only on a real
   TCP handle, so a connected socket can never be passed off as the process's
   own output; the `fd` getter succeeds only on a real libuv stream.
3. Otherwise `unknown`, which no allowlist contains.

`stdout`, `stderr` and `pipe` — destinations policy allows by default — are
therefore claims only a pipe or terminal handle can make.

### 3. Sinks above the socket, where the socket is blind

- **HTTP/2**: the headers given to `session.request()` and the bodies written to
  the stream it returns. The prototypes are not exported, so they are hooked
  from the first session and stream that `http2.connect` produces.
- **`fetch`**: the URL, the headers, and a body that is text or bytes, before
  the call is made. One finding per secret per host.
- **`WebSocket`**: the URL and headers it is opened with, and each `send()`
  before the frame is masked. The constructor is wrapped in a `Proxy`, so
  `instanceof`, subclassing and the static constants are unchanged; a native
  WebSocket connection is also now a `net.connect` event, which on Bun and Deno
  it never was.

### 4. One verdict per flow, not per secret

A verdict is remembered per connection _and destination_. A datagram socket has
as many destinations as it is given; allowing a secret to the first must not
allow it to the second.

## Consequences

- **`socket._handle` is no longer a way past.** Nor is a buffer rewritten while
  it waits for the connection.
- **The price is unchanged**: where the handle is hooked the data is scanned
  once, there. Standard output is the exception — scanned at the stream too, so
  a refusal can drop the line and leave the stream alive — and shares its
  verdict with the handle, so nothing is reported twice.
- **Three false positives surfaced and were fixed**, each a runtime calling an
  intercepted function from its own callback, with nobody on the stack, and
  being refused under `--enforce` as nobody's:
  - `dgram` replays a `send` made before the socket was bound. The replay is
    offered the first call's stack.
  - Bun's `dgram` binds through `Bun.udpSocket`. That call is offered the stack
    of the `bind` that caused it.
  - Bun's built-ins ask for `process.binding('uv')`. A call for that one
    binding whose immediate caller is a Bun built-in is the runtime's.
- **A datagram is named by address**, not by the hostname the caller gave:
  `dgram` resolves before it sends. A `flows` entry for UDP lists addresses.

## What this still does not see

- **A buffer rewritten after the kernel was handed it.** A large write on a
  slow connection is sent in pieces; the tail can be changed after the scan and
  before it leaves. Only copying every buffer would close this, and that is not
  a price worth charging every write for.
- **Native handles dephawk cannot reach.** HTTP/2's own native stream is not
  hooked — its sink is the JavaScript stream above it, with the queued-buffer
  gap that implies. Bun's sockets are not libuv handles at all; Deno's are
  imitations in JavaScript. On both, the stream-level hook is the only one.
- **A body that is a stream, a `Blob` or a `FormData`** given to `fetch`, whose
  bytes are not available without consuming it. On Node they are read at the
  socket; on Bun and Deno they are not read.
- **WebSocket libraries.** Only the global `WebSocket` is hooked. The `ws`
  package masks its own frames and writes them to a socket, where they are
  noise.
- **A destination forged where there is no handle to ask.** On Bun and Deno a
  socket is named by what dephawk saw it connected to, else by its own
  properties.
- Everything ADR 0009 lists that is a limit of recognising, not of reaching:
  transforms outside the list, pieces under 15 bytes, secrets never seen
  arriving.

## Not done

**Hooking `tls.connect` options** to report a connection made with
`rejectUnauthorized: false`. It is a per-call option many honest packages pass
for internal hosts, and surfacing it means either a new capability or a detail
suffix every host matcher would have to learn to ignore. The process-wide form
(`NODE_TLS_REJECT_UNAUTHORIZED=0`) is already a named technique.
