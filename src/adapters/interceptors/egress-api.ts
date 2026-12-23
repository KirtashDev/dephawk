import { DroppedWrite, hostPort, inspectOutbound } from './egress-core.js';
import {
  captureStack,
  loadBuiltin,
  patchMethod,
  withOwner,
  type AnyFn,
  type RecordFn,
} from './support.js';
import { tracking } from './taint.js';

/**
 * Sinks that sit above the socket, for the data a socket-level scan cannot
 * read.
 *
 * - **HTTP/2.** Headers are compressed and the frames are written by native
 *   code straight to the connection: nothing passes `net.Socket._write`. The
 *   headers handed to `session.request()` and the bodies written to the stream
 *   it returns are scanned here instead.
 * - **`fetch`.** On Node it ends in a socket write that is already scanned; on
 *   Bun and Deno it is native and ends nowhere JavaScript can see. The URL,
 *   the headers and a body that is text or bytes are scanned before the call.
 * - **`WebSocket`.** A client frame is XOR-masked with a random key before it
 *   is written — the protocol requires it — so what reaches the socket never
 *   contains the payload as it was. `send()` is the last place it does.
 *
 * Not scanned: a body that is a stream, a `Blob` or a `FormData`, whose bytes
 * are not available without consuming it.
 */

const http2 = loadBuiltin('node:http2');

/** The interceptor these hooks are reported under. */
const OWNER = 'egress';

/** Where each HTTP/2 session and stream leads, and who asked for the stream. */
let sessionTargets = new WeakMap<object, string>();
let streamNotes = new WeakMap<object, { target: string; stack: string }>();
/** Prototypes already hooked — found lazily, from the first instance seen. */
let hooked = new WeakSet<object>();

/**
 * One key per destination for calls that have no connection object of their
 * own, so a client that sends its token on every `fetch` is one finding per
 * host. Bounded; an evicted host is simply reported again.
 */
const hostKeys = new Map<string, object>();
const MAX_HOST_KEYS = 256;

function keyFor(destination: string): object {
  let key = hostKeys.get(destination);
  if (key === undefined) {
    if (hostKeys.size >= MAX_HOST_KEYS) {
      const oldest = hostKeys.keys().next();
      if (oldest.done !== true) {
        hostKeys.delete(oldest.value);
      }
    }
    key = {};
    hostKeys.set(destination, key);
  }
  return key;
}

/** Native `url` getter of `WebSocket.prototype`, taken at install. */
let socketUrl: AnyFn | null = null;

export function installApiSinks(record: RecordFn, restores: (() => void)[]): void {
  const connect = patchMethod(
    http2 as Record<string, unknown>,
    'connect',
    (original) =>
      function (this: unknown, ...args: unknown[]): unknown {
        const session: unknown = original.apply(this, args);
        try {
          adoptSession(session, urlDestination(args[0]), record, restores);
        } catch {
          /* a session dephawk could not hook is still a session */
        }
        return session;
      },
  );
  if (connect) {
    restores.push(connect);
  }

  const WebSocketClass = (globalThis as { WebSocket?: unknown }).WebSocket;
  const proto =
    typeof WebSocketClass === 'function'
      ? ((WebSocketClass as { prototype?: unknown }).prototype as
          Record<string, unknown> | undefined)
      : undefined;
  if (proto) {
    const found = Object.getOwnPropertyDescriptor(proto, 'url')?.get;
    socketUrl = typeof found === 'function' ? (found as AnyFn) : null;
    const send = patchMethod(
      proto,
      'send',
      (original) =>
        function (this: object, ...args: unknown[]): unknown {
          if (tracking()) {
            const refusal = inspectOutbound(this, [args[0]], record, {
              continuous: false,
              destination: () => webSocketDestination(this),
            });
            if (refusal !== null) {
              throw refusal;
            }
          }
          return original.apply(this, args);
        },
    );
    if (send) {
      restores.push(send);
    }
  }

  restores.push(() => {
    sessionTargets = new WeakMap();
    streamNotes = new WeakMap();
    hooked = new WeakSet();
    hostKeys.clear();
    socketUrl = null;
  });
}

/** Hook `request` on a client session's prototype, the first time one is seen. */
function adoptSession(
  session: unknown,
  target: string,
  record: RecordFn,
  restores: (() => void)[],
): void {
  if (typeof session !== 'object' || session === null) {
    return;
  }
  sessionTargets.set(session, target);
  const proto = ownerOf(session, 'request');
  if (proto === null || hooked.has(proto)) {
    return;
  }
  hooked.add(proto);
  // Installed long after `install` returned: still the egress interceptor's.
  const restore = withOwner(OWNER, () =>
    patchMethod(
      proto,
      'request',
      (original) =>
        function (this: object, ...args: unknown[]): unknown {
          const destination = sessionTargets.get(this) ?? 'unknown';
          if (tracking()) {
            const refusal = inspectOutbound(this, headerValues(args[0]), record, {
              continuous: false,
              destination: () => destination,
            });
            if (refusal !== null) {
              throw refusal;
            }
          }
          const stream: unknown = original.apply(this, args);
          try {
            adoptStream(stream, destination, record, restores);
          } catch {
            /* as above */
          }
          return stream;
        },
    ),
  );
  if (restore) {
    restores.push(restore);
  }
}

/** Hook `_write`/`_writev` on the HTTP/2 stream prototype, once. */
function adoptStream(
  stream: unknown,
  target: string,
  record: RecordFn,
  restores: (() => void)[],
): void {
  if (typeof stream !== 'object' || stream === null) {
    return;
  }
  streamNotes.set(stream, { target, stack: captureStack() });
  const proto = ownerOf(stream, '_write');
  // The first prototype that defines `_write` must be HTTP/2's own. If it is
  // the generic stream base, this is not a shape dephawk knows; leave it.
  if (
    proto === null ||
    hooked.has(proto) ||
    !/Http2Stream/.test(String((proto['constructor'] as { name?: unknown })?.name))
  ) {
    return;
  }
  hooked.add(proto);
  for (const key of ['_write', '_writev']) {
    const restore = withOwner(OWNER, () =>
      patchMethod(
        proto,
        key,
        (original) =>
          function (this: object, ...args: unknown[]): unknown {
            if (tracking()) {
              const chunks =
                key === '_writev' && Array.isArray(args[0])
                  ? (args[0] as unknown[])
                  : [args[0]];
              const note = streamNotes.get(this);
              const refusal = inspectOutbound(this, chunks, record, {
                destination: () => note?.target ?? 'unknown',
                writers: () => (note === undefined ? [] : [note.stack]),
              });
              if (refusal !== null) {
                const callback = args[args.length - 1];
                if (typeof callback === 'function') {
                  (callback as AnyFn)(refusal instanceof DroppedWrite ? null : refusal);
                  return undefined;
                }
                throw refusal;
              }
            }
            return original.apply(this, args);
          },
      ),
    );
    if (restore) {
      restores.push(restore);
    }
  }
}

/** The first prototype in `value`'s chain that defines `name` itself. */
function ownerOf(value: object, name: string): Record<string, unknown> | null {
  for (
    let proto = Object.getPrototypeOf(value) as object | null;
    proto !== null && proto !== Object.prototype;
    proto = Object.getPrototypeOf(proto) as object | null
  ) {
    if (
      Object.prototype.hasOwnProperty.call(proto, name) &&
      typeof (proto as Record<string, unknown>)[name] === 'function'
    ) {
      return proto as Record<string, unknown>;
    }
  }
  return null;
}

/**
 * A `fetch` about to be made: its URL, its headers and its body, if the body
 * is text or bytes. Returns the error to reject with, or null.
 */
export function inspectFetch(
  input: unknown,
  init: unknown,
  detail: string,
  record: RecordFn,
): Error | null {
  if (!tracking()) {
    return null;
  }
  const chunks: unknown[] = [detail];
  try {
    if (isObject(input) && !(input instanceof URL)) {
      chunks.push(...headerValues(input['headers']));
    }
    if (isObject(init)) {
      chunks.push(...headerValues(init['headers']));
      const body = init['body'];
      if (
        typeof body === 'string' ||
        body instanceof ArrayBuffer ||
        ArrayBuffer.isView(body)
      ) {
        chunks.push(body);
      } else if (body instanceof URLSearchParams) {
        chunks.push(body.toString());
      }
    }
  } catch {
    /* a hostile getter on the request: what was collected is still scanned */
  }
  const destination = urlDestination(detail);
  return inspectOutbound(keyFor(destination), chunks, record, {
    continuous: false,
    destination: () => destination,
  });
}

/**
 * A `WebSocket` about to be opened: a secret in its URL, or in the headers
 * some runtimes accept as a second argument. Returns the error to throw, or
 * null.
 */
export function inspectWebSocketOpen(
  args: readonly unknown[],
  record: RecordFn,
): Error | null {
  if (!tracking()) {
    return null;
  }
  const url = args[0] instanceof URL ? args[0].href : String(args[0]);
  const chunks: unknown[] = [url];
  try {
    if (isObject(args[1]) && !Array.isArray(args[1])) {
      chunks.push(...headerValues(args[1]['headers']));
    }
  } catch {
    /* as in inspectFetch */
  }
  const destination = urlDestination(url);
  return inspectOutbound(keyFor(destination), chunks, record, {
    continuous: false,
    destination: () => destination,
  });
}

function webSocketDestination(socket: object): string {
  try {
    // The prototype's own getter, not `socket.url`: an instance can carry a
    // property of that name saying anything.
    const url: unknown = socketUrl?.call(socket);
    if (typeof url === 'string') {
      return urlDestination(url);
    }
  } catch {
    /* not a real WebSocket */
  }
  return 'unknown';
}

const DEFAULT_PORTS: Readonly<Record<string, number>> = {
  'http:': 80,
  'ws:': 80,
  'https:': 443,
  'wss:': 443,
};

/** `host:port` for a URL, with the scheme's default port filled in. */
export function urlDestination(target: unknown): string {
  try {
    const url = target instanceof URL ? target : new URL(String(target));
    if (url.hostname.length === 0) {
      return 'unknown';
    }
    const port = url.port.length > 0 ? Number(url.port) : DEFAULT_PORTS[url.protocol];
    return hostPort(url.hostname, port);
  } catch {
    return 'unknown';
  }
}

/** Header names and values, from any of the shapes an API accepts them in. */
function headerValues(headers: unknown): unknown[] {
  const out: unknown[] = [];
  if (!isObject(headers)) {
    return out;
  }
  const push = (value: unknown, name: unknown): void => {
    if (typeof name === 'string') {
      out.push(name);
    }
    if (typeof value === 'string') {
      out.push(value);
    } else if (Array.isArray(value)) {
      for (const item of value) {
        if (typeof item === 'string') {
          out.push(item);
        }
      }
    }
  };
  if (Array.isArray(headers)) {
    for (const pair of headers) {
      if (Array.isArray(pair)) {
        push(pair[1], pair[0]);
      }
    }
    return out;
  }
  const each = headers['forEach'];
  if (typeof each === 'function' && typeof headers['get'] === 'function') {
    // A `Headers` object.
    (each as AnyFn).call(headers, push);
    return out;
  }
  for (const name of Object.keys(headers)) {
    push(headers[name], name);
  }
  return out;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}
