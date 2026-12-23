import type { CapabilityInterceptor, Disposable } from '../../application/ports.js';
import { dnsDestination, formatFlow } from '../../domain/flow.js';
import {
  DroppedWrite,
  datagramHandle,
  hostPort,
  inspectOutbound,
  resetEgressState,
} from './egress-core.js';
import { installApiSinks } from './egress-api.js';
import {
  blockedError,
  loadBuiltin,
  patchMethod,
  prototypeOf,
  report,
  restorer,
  type AnyFn,
  type RecordFn,
} from './support.js';
import {
  datagramSender,
  handleNote,
  noteHandle,
  scanOutbound,
  socketTarget,
  startTaint,
  tracking,
  writersOf,
} from './taint.js';

const net = loadBuiltin('node:net');
const tls = loadBuiltin('node:tls');
const util = loadBuiltin('node:util') as {
  getSystemErrorMap?: () => Map<number, [string, string]>;
};

/**
 * `process.binding`, taken when this module loads — before the binding
 * interceptor replaces it, so asking for the handle classes below is not
 * itself reported as a dependency reaching for native internals.
 */
const rawBinding: unknown = (process as { binding?: unknown }).binding;

/** Real Node, not a runtime imitating its handles in JavaScript. */
const NATIVE_NODE =
  (globalThis as { Deno?: unknown }).Deno === undefined &&
  (process.versions as { bun?: string }).bun === undefined &&
  (process.release as { name?: string } | undefined)?.name === 'node';

/** Every way a native stream handle is given data to send. */
const HANDLE_WRITES = [
  'writeBuffer',
  'writeAsciiString',
  'writeUtf8String',
  'writeUcs2String',
  'writeLatin1String',
  'writev',
] as const;

/** dephawk's own wrappers on the handle prototypes — see {@link coveredBelow}. */
let handleWrappers = new WeakSet<object>();

/**
 * Which stream a handle was first seen under. Only used to find the HTTP
 * request a socket is carrying, for attribution; never to decide where the
 * handle leads or whether a secret may go there.
 */
let owners = new WeakMap<object, object>();

/** Remembered answers of {@link isLocalHandle}: a handle's kind does not change. */
let localHandles = new WeakMap<object, boolean>();

/** Brand checks and facts read straight from native code — see {@link handleDestination}. */
let tcpPeerName: AnyFn | null = null;
let streamFd: AnyFn | null = null;
let udpPeerName: AnyFn | null = null;
let udpCovered = false;

/** The errno a refused native write reports. */
const EPERM = ((): number => {
  try {
    for (const [code, [name]] of util.getSystemErrorMap?.() ?? []) {
      if (name === 'EPERM') {
        return code;
      }
    }
  } catch {
    /* fall through */
  }
  return -1;
})();

/**
 * Finds secrets in what the process writes out.
 *
 * Hooks `net.Socket.prototype._write` and `_writev`, the two functions every
 * byte bound for a TCP connection, a TLS connection (as plaintext, before it is
 * encrypted), a Unix socket or a pipe passes through — whichever of `write`,
 * `end`, `http`, `https`, `fetch` or `Writable.prototype.write.call(socket, …)`
 * put it there. Each chunk is scanned for the fingerprints of the secrets
 * dephawk knows the process holds, and a sighting is recorded as `data.egress`:
 * *this secret, to that destination*.
 *
 * The stream-implementation methods rather than the public ones, for two
 * reasons. They are the narrowest point: the public `write` is one of several
 * ways in, and `end(data)` does not go through it. And they are where a write
 * can be refused cleanly — failing the stream's own callback destroys the
 * socket with an error and sends nothing, whereas a throw from a write that
 * `http` deferred until the socket connected would land in a callback nobody
 * is positioned to catch.
 *
 * By then the caller is often off the stack, so attribution is offered the
 * stacks of whoever built the request, opened the socket, or last dialled the
 * host — see {@link writersOf}.
 *
 * On Node there is a second layer underneath: the native handle's own write
 * methods (see {@link hookHandles}). `socket._handle` is reachable from
 * JavaScript, and a write made on it never passes `_write`; and a `Buffer`
 * queued by a write before the socket connected can be rewritten between the
 * scan and the moment it is sent. Where the handle is hooked the scan happens
 * there — at the last point JavaScript sees the data — and `_write` only notes
 * which stream the handle belongs to.
 *
 * Datagrams are scanned at `UDP.prototype.send` on Node and through
 * {@link inspectDatagram} elsewhere. HTTP/2, `fetch` and `WebSocket` have their
 * own sinks in `egress-api.ts`.
 */
export class EgressInterceptor implements CapabilityInterceptor {
  readonly name = 'egress';

  install(record: RecordFn): Disposable {
    const restores: (() => void)[] = [];
    // Before the env interceptor in the install order, so this is still the
    // real environment.
    const stop = startTaint(process.env);

    if (NATIVE_NODE) {
      hookHandles(record, restores);
    }

    const proto = prototypeOf((net as { Socket?: unknown }).Socket);
    if (proto) {
      const single = patchMethod(
        proto,
        '_write',
        (original) =>
          function (
            this: object,
            chunk: unknown,
            encoding: unknown,
            callback: unknown,
          ): unknown {
            if (tracking()) {
              const refusal = atStream(this, [chunk], record);
              if (refusal !== null) {
                return refuse(refusal, callback);
              }
            }
            return original.call(this, chunk, encoding, callback);
          },
      );
      const many = patchMethod(
        proto,
        '_writev',
        (original) =>
          function (this: object, chunks: unknown, callback: unknown): unknown {
            if (tracking() && Array.isArray(chunks)) {
              const refusal = atStream(this, chunks as unknown[], record);
              if (refusal !== null) {
                return refuse(refusal, callback);
              }
            }
            // Bun's `_writev` hands each chunk on to `_write`, which scans it
            // a second time. Deliberately not suppressed: a flag that says
            // "already scanned" for the duration of this call is a flag a
            // replaced handle method could write under. The verdict is
            // remembered per stream, so the second look records nothing new.
            return original.call(this, chunks, callback);
          },
      );
      for (const restore of [single, many]) {
        if (restore) {
          restores.push(restore);
        }
      }
    }

    installApiSinks(record, restores);

    restores.push(() => {
      stop();
      resetEgressState();
      handleWrappers = new WeakSet();
      owners = new WeakMap();
      localHandles = new WeakMap();
      tcpPeerName = null;
      streamFd = null;
      udpPeerName = null;
      udpCovered = false;
    });
    return restorer(restores);
  }
}

/**
 * Scan a write at the stream, unless the native handle underneath will.
 *
 * Three cases. No hooked handle (Bun, Deno, a handle someone has planted a
 * method on): scanned here, named by what the stream says. A hooked handle that
 * leads off the machine: not scanned here at all — the handle hook sees the
 * same data later and closer to the wire. A hooked handle that is the
 * process's own output: scanned here *as that handle*, so that a refusal can
 * drop the line and leave the stream alive, which only this level can do, and
 * so that the handle hook, finding the verdict already reached, says nothing
 * twice.
 */
function atStream(
  stream: object,
  chunks: readonly unknown[],
  record: RecordFn,
): Error | null {
  const handle = hookedHandleOf(stream);
  if (handle === null) {
    return inspectOutbound(stream, chunks, record, {
      destination: () => destinationOf(stream),
      writers: (destination) => writersOf(stream, destination),
    });
  }
  return isLocalHandle(handle) ? inspectHandle(handle, chunks, record) : null;
}

/**
 * Refuse a write the way a stream implementation reports any failed write:
 * through its callback. The stream then errors and destroys itself, and nothing
 * reaches the wire.
 */
function refuse(refusal: Error, callback: unknown): undefined {
  if (typeof callback === 'function') {
    (callback as AnyFn)(refusal instanceof DroppedWrite ? null : refusal);
    return undefined;
  }
  throw refusal;
}

/**
 * The native handle under `stream`, if every write method it answers to is
 * dephawk's own wrapper; otherwise null.
 *
 * A handle with a method planted on it, or with a prototype dephawk never
 * saw, does not count: the stream is then scanned where it is, and the planted
 * method, to put anything on the wire, still has to go through a wrapper.
 */
function hookedHandleOf(stream: object): object | null {
  try {
    const handle = (stream as { _handle?: unknown })._handle;
    if (typeof handle !== 'object' || handle === null) {
      return null;
    }
    for (const name of HANDLE_WRITES) {
      const method = (handle as Record<string, unknown>)[name];
      if (typeof method !== 'function' || !handleWrappers.has(method)) {
        return null;
      }
    }
    if (!owners.has(handle)) {
      owners.set(handle, stream);
    }
    return handle;
  } catch {
    return null;
  }
}

/** Whether a handle is the process's own output or a pipe — asked once each. */
function isLocalHandle(handle: object): boolean {
  let local = localHandles.get(handle);
  if (local === undefined) {
    const destination = handleDestination(handle);
    local =
      destination === 'stdout' || destination === 'stderr' || destination === 'pipe';
    localHandles.set(handle, local);
  }
  return local;
}

/**
 * Hook the native handles' write methods — Node only.
 *
 * `LibuvStreamWrap.prototype` (shared by TCP, pipes and TTYs) and
 * `TLSWrap.prototype` each carry six ways to hand over data. They are what
 * `net.Socket.prototype._write` itself calls, they are reachable from any
 * socket as `socket._handle`, and before this hook a call made on them
 * directly was a write dephawk never saw.
 *
 * The classes are taken from `process.binding` once, here, so the hooks are in
 * place before any other code holds a handle — a wrapper installed after
 * someone has kept the original is no hook at all. Nothing else is read from
 * the bindings, and nothing is kept but the prototypes' own accessors, which
 * are used as brand checks: `getpeername` succeeds only on a real TCP handle
 * and the `fd` getter only on a real libuv stream, whatever the object says
 * about itself.
 */
function hookHandles(record: RecordFn, restores: (() => void)[]): void {
  const classes = nativeClasses();
  const tcp = prototypeOf(classes['TCP']);
  let udp = prototypeOf(classes['UDP']);
  tcpPeerName = method(tcp, 'getpeername');

  const done = new Set<object>();
  /** Wrap the write methods on whichever prototype in `start`'s chain owns them. */
  const adopt = (start: object | null): void => {
    for (
      let proto: object | null = start;
      proto !== null && proto !== Object.prototype;
      proto = Object.getPrototypeOf(proto) as object | null
    ) {
      if (
        done.has(proto) ||
        !Object.prototype.hasOwnProperty.call(proto, 'writeBuffer')
      ) {
        continue;
      }
      done.add(proto);
      streamFd ??= getter(proto, 'fd');
      for (const key of HANDLE_WRITES) {
        const restore = patchMethod(proto as Record<string, unknown>, key, (original) => {
          const wrapper = function (this: object, ...args: unknown[]): unknown {
            if (tracking()) {
              const chunks = key === 'writev' ? vector(args[1], args[2]) : [args[1]];
              const errno = atHandle(this, args[0], chunks, record);
              if (errno !== 0) {
                return errno;
              }
            }
            return original.apply(this, args);
          };
          handleWrappers.add(wrapper);
          return wrapper;
        });
        if (restore) {
          restores.push(restore);
        }
      }
    }
  };

  for (const name of ['TCP', 'Pipe', 'TTY', 'TLSWrap']) {
    adopt(prototypeOf(classes[name]));
  }
  if (done.size === 0) {
    // Node's permission model (`--permission`) refuses `process.binding` to
    // everyone, dephawk included. The same prototypes are reachable from
    // handles this process already owns, asked for here — before any
    // dependency has run — so nothing they say can have been arranged: TCP,
    // pipes and terminals share the one that carries the write methods.
    for (const handle of ownHandles()) {
      adopt(Object.getPrototypeOf(handle) as object | null);
    }
    udp ??= datagramPrototype();
  }
  udpPeerName = method(udp, 'getpeername');

  // A TLS session layered on a socket that is already connected (STARTTLS, an
  // HTTPS request through a proxy tunnel) never passes `connect`: the new
  // handle inherits the name of the one it wraps, at the moment it is made.
  const tlsSocket = prototypeOf((tls as { TLSSocket?: unknown }).TLSSocket);
  if (tlsSocket) {
    const restore = patchMethod(
      tlsSocket,
      '_wrapHandle',
      (original) =>
        function (this: object, ...args: unknown[]): unknown {
          const wrapped: unknown = original.apply(this, args);
          // Where the class could not be had at install, this is the first
          // sight of it: a handle the real `_wrapHandle` has just made, which
          // nothing else has touched. A no-op once adopted.
          if (typeof wrapped === 'object' && wrapped !== null) {
            adopt(Object.getPrototypeOf(wrapped) as object | null);
          }
          try {
            const under = handleNote(
              (args[0] as { _handle?: unknown } | undefined)?._handle,
            );
            if (under !== undefined) {
              noteHandle(wrapped, under.detail, under.stack);
            }
          } catch {
            /* a wrapped stream that is not a socket: the handle stays unnamed */
          }
          return wrapped;
        },
    );
    if (restore) {
      restores.push(restore);
    }
  }

  if (udp) {
    for (const key of ['send', 'send6']) {
      const restore = patchMethod(
        udp,
        key,
        (original) =>
          function (this: object, ...args: unknown[]): unknown {
            if (tracking() && Array.isArray(args[1])) {
              const refusal = inspectOutbound(this, args[1] as unknown[], record, {
                continuous: false,
                destination: () => datagramDestination(this, args),
                writers: () => {
                  const sender = datagramSender(this);
                  return sender === undefined ? [] : [sender];
                },
              });
              if (refusal !== null) {
                return failRequest(args[0], refusal);
              }
            }
            return original.apply(this, args);
          },
      );
      if (restore) {
        restores.push(restore);
        udpCovered = true;
      }
    }
  }
}

/** The native handles under this process's own output streams, where they have one. */
function ownHandles(): object[] {
  const found: object[] = [];
  for (const name of ['stderr', 'stdout'] as const) {
    try {
      // A stream redirected to a file has no handle; that is not an error.
      const handle = (process[name] as { _handle?: unknown })._handle;
      if (typeof handle === 'object' && handle !== null) {
        found.push(handle);
      }
    } catch {
      /* a closed descriptor: nothing to learn from it */
    }
  }
  return found;
}

/**
 * `UDP.prototype`, from a datagram socket made for the purpose and closed at
 * once. Making one opens nothing: a UDP socket has no port until it is bound.
 */
function datagramPrototype(): Record<string, unknown> | null {
  try {
    const socket = loadBuiltin<{
      createSocket: (type: string) => { close: () => void };
    }>('node:dgram').createSocket('udp4');
    const handle = datagramHandle(socket);
    socket.close();
    for (
      let proto: object | null =
        handle === undefined ? null : Object.getPrototypeOf(handle);
      proto !== null && proto !== Object.prototype;
      proto = Object.getPrototypeOf(proto) as object | null
    ) {
      if (Object.prototype.hasOwnProperty.call(proto, 'send')) {
        return proto as Record<string, unknown>;
      }
    }
  } catch {
    /* no datagram sockets here: their sends are read above the handle instead */
  }
  return null;
}

/** The handle classes, or nothing where the runtime will not give them. */
function nativeClasses(): Record<string, unknown> {
  const found: Record<string, unknown> = {};
  if (typeof rawBinding !== 'function') {
    return found;
  }
  // `process.binding` warns under `--pending-deprecation`. The warning would be
  // about dephawk, on every monitored start, and there is nothing the user
  // could do with it.
  const holder = process as { noDeprecation?: boolean | undefined };
  const before = holder.noDeprecation;
  holder.noDeprecation = true;
  try {
    for (const [binding, name] of [
      ['tcp_wrap', 'TCP'],
      ['pipe_wrap', 'Pipe'],
      ['tty_wrap', 'TTY'],
      ['tls_wrap', 'TLSWrap'],
      ['udp_wrap', 'UDP'],
    ] as const) {
      try {
        const exports = (rawBinding as AnyFn).call(process, binding) as Record<
          string,
          unknown
        > | null;
        found[name] = exports?.[name];
      } catch {
        /* not built into this Node */
      }
    }
  } finally {
    holder.noDeprecation = before;
  }
  return found;
}

function method(proto: Record<string, unknown> | null, name: string): AnyFn | null {
  const value = proto?.[name];
  return typeof value === 'function' ? (value as AnyFn) : null;
}

function getter(proto: object, name: string): AnyFn | null {
  const found = Object.getOwnPropertyDescriptor(proto, name)?.get;
  return typeof found === 'function' ? (found as AnyFn) : null;
}

/** The data in a native `writev(req, chunks, allBuffers)` call. */
function vector(chunks: unknown, allBuffers: unknown): readonly unknown[] {
  if (!Array.isArray(chunks)) {
    return [];
  }
  if (allBuffers === true) {
    return chunks as unknown[];
  }
  // Otherwise the array alternates: data, encoding, data, encoding…
  const data: unknown[] = [];
  for (let i = 0; i < chunks.length; i += 2) {
    data.push(chunks[i]);
  }
  return data;
}

/**
 * Scan a native write. Returns 0 to let it through, or the errno the native
 * method should report instead of writing — which `net` turns into a failed
 * write and a destroyed socket, exactly as it does a real one.
 */
function atHandle(
  handle: object,
  req: unknown,
  chunks: readonly unknown[],
  record: RecordFn,
): number {
  const refusal = inspectHandle(handle, chunks, record);
  return refusal === null ? 0 : failRequest(req, refusal);
}

function inspectHandle(
  handle: object,
  chunks: readonly unknown[],
  record: RecordFn,
): Error | null {
  return inspectOutbound(handle, chunks, record, {
    destination: () => handleDestination(handle),
    writers: (destination) => writersOf(owners.get(handle), destination, handle),
  });
}

function failRequest(req: unknown, refusal: Error): number {
  try {
    if (typeof req === 'object' && req !== null) {
      // `net` appends this to the error it builds from the errno.
      (req as { error?: unknown }).error = refusal.message;
    }
  } catch {
    /* a frozen request object: the errno alone still stops the write */
  }
  return EPERM;
}

/**
 * Where a native handle's bytes go, from what cannot be forged.
 *
 * First, what dephawk saw the handle being connected to — recorded once, at
 * `connect`, and never replaced. Then what the handle itself reports through
 * the native accessors taken at install: a peer address, which only a TCP
 * handle has, so a connected socket can never pass for anything else; then a
 * descriptor, which only a pipe or a terminal has by this point. Nothing is
 * read from the JavaScript objects around the handle, all of which belong to
 * whoever is writing.
 */
function handleDestination(handle: object): string {
  const noted = handleNote(handle)?.detail;
  if (noted !== undefined) {
    return noted;
  }
  if (tcpPeerName !== null) {
    try {
      const peer: { address?: unknown; port?: unknown } = {};
      tcpPeerName.call(handle, peer);
      // A TCP handle, connected or not: never the process's own output.
      return typeof peer.address === 'string' && peer.address.length > 0
        ? hostPort(peer.address, peer.port)
        : 'unknown';
    } catch {
      /* not a TCP handle */
    }
  }
  if (streamFd !== null) {
    try {
      const fd: unknown = streamFd.call(handle);
      if (fd === 1) {
        return 'stdout';
      }
      if (fd === 2) {
        return 'stderr';
      }
      return 'pipe';
    } catch {
      /* not a libuv stream: TLS over something dephawk did not see wrapped */
    }
  }
  return 'unknown';
}

/** Where a native `send(req, list, count[, port, ip], hasCallback)` goes. */
function datagramDestination(handle: object, args: readonly unknown[]): string {
  if (typeof args[3] === 'number' && typeof args[4] === 'string') {
    return `udp://${hostPort(args[4], args[3])}`;
  }
  if (udpPeerName !== null) {
    try {
      const peer: { address?: unknown; port?: unknown } = {};
      udpPeerName.call(handle, peer);
      if (typeof peer.address === 'string' && peer.address.length > 0) {
        return `udp://${hostPort(peer.address, peer.port)}`;
      }
    } catch {
      /* not connected */
    }
  }
  return 'unknown';
}

/**
 * A datagram about to be sent through `dgram`, on a runtime whose native send
 * dephawk cannot hook. Returns the error to throw, or null. Where the native
 * hook is in place this does nothing: the datagram is scanned there.
 */
export function inspectDatagram(
  socket: object,
  message: unknown,
  detail: string,
  sender: string,
  record: RecordFn,
): Error | null {
  if (udpCovered || !tracking()) {
    return null;
  }
  const chunks = Array.isArray(message) ? (message as unknown[]) : [message];
  return inspectOutbound(socket, chunks, record, {
    continuous: false,
    // `udp` alone is a send on a connected socket, whose target this hook
    // does not carry.
    destination: () => (detail === 'udp' ? 'unknown' : detail),
    writers: () => [sender],
  });
}

/**
 * A hostname about to be resolved, checked for a secret riding in its labels.
 * Returns the error to fail the lookup with, or null.
 *
 * Dots are removed first: an encoded secret is cut to fit DNS labels, and the
 * dots between them are the transport's, not the payload's.
 */
export function inspectHostname(hostname: string, record: RecordFn): Error | null {
  if (!tracking()) {
    return null;
  }
  // A name does not keep its case on the wire, and the encodings that fit in
  // one (hex, base32) are registered in the case an encoder emits — so it is
  // read in both.
  const payload = hostname.replace(/\./g, '');
  const labels = new Set<string>();
  for (const text of [payload.toLowerCase(), payload.toUpperCase(), payload]) {
    for (const match of scanOutbound(text)) {
      labels.add(match.label);
    }
  }
  const destination = dnsDestination(hostname);
  for (const label of labels) {
    const decision = report(record, 'data.egress', formatFlow(label, destination));
    if (!decision.allow) {
      return blockedError(`${label} in a DNS query`, decision.reason);
    }
  }
  return null;
}

/**
 * Where a stream's bytes go: the process's own output, the target it was
 * connected to, the peer it reports, or a local pipe.
 *
 * `pipe` is only said of a handle that is one. It is a destination policy lets
 * through by default, so "could not tell" must never read as it — a socket
 * whose target dephawk did not see is `unknown`, which no allowlist contains.
 */
function destinationOf(stream: object): string {
  try {
    // What dephawk itself saw the socket being pointed at comes first: every
    // other answer here is read off the stream, and the stream belongs to
    // whoever is writing. A connected socket dressed up as standard output is
    // still named by where it was connected.
    const target = socketTarget(stream);
    if (target !== undefined) {
      return target;
    }
    const socket = stream as Record<string, unknown>;
    if (socket['_isStdio'] === true) {
      if (socket['fd'] === 1) {
        return 'stdout';
      }
      if (socket['fd'] === 2) {
        return 'stderr';
      }
    }
    const host =
      text(socket['_host']) ??
      text(socket['servername']) ??
      text(socket['remoteAddress']);
    if (host !== undefined) {
      const port = socket['remotePort'];
      const shown = host.includes(':') ? `[${host}]` : host;
      return typeof port === 'number' ? `${shown}:${port}` : shown;
    }
    const handle = socket['_handle'];
    if (
      typeof handle === 'object' &&
      handle !== null &&
      (handle as { constructor?: { name?: unknown } }).constructor?.name === 'Pipe'
    ) {
      return 'pipe';
    }
  } catch {
    /* a socket in a state where its own getters throw */
  }
  return 'unknown';
}

function text(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}
