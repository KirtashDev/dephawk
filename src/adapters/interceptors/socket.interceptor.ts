import type { CapabilityInterceptor, Disposable } from '../../application/ports.js';
import { isLoopbackHost, tunnelRequest } from '../../domain/egress.js';
import { extractHost } from '../../domain/host.js';
import { isInternalTarget } from '../../domain/threat.js';
import {
  blockedError,
  captureStack,
  patchMethod,
  prototypeOf,
  restorer,
  type AnyFn,
  type RecordFn,
  loadBuiltin,
} from './support.js';
import { runWithCauses } from '../attribution/scheduling-context.js';
import { datagramHandle } from './egress-core.js';
import { inspectDatagram } from './egress.interceptor.js';
import { egressEndpoint, egressRefusal, goesThroughProxy } from './egress-tunnel.js';
import { settleAsBag, settleBag, settleList, toText } from './settle.js';
import { noteDatagramSender, noteHandle, noteSocket } from './taint.js';

const net = loadBuiltin('node:net');
const dgram = loadBuiltin('node:dgram');
const tls = loadBuiltin('node:tls');

/**
 * Intercepts raw transport-level egress that bypasses the `http`/`https`/`fetch`
 * entrypoints, at the one chokepoint they all funnel through:
 * `net.Socket.prototype.connect` (TCP, and TLS — `tls.connect` and `TLSSocket`
 * connect their underlying socket through it), plus `dgram.Socket`
 * `send`/`connect` (UDP). Recorded as `net.connect` with `host:port` as the
 * detail, so raw sockets are gated by the same per-package host allowlist as
 * HTTP.
 *
 * Patching the prototype rather than the module-level `net.connect`/
 * `net.createConnection`/`tls.connect` is deliberate: those all delegate to
 * `Socket.prototype.connect`, so this covers them *and* the case they missed —
 * `new net.Socket().connect(port, ip)`, a plain socket to a hardcoded C2 IP,
 * which was invisible while only the module functions were patched (a hostname
 * was caught by DNS in passing, but a bare IP literal was not).
 *
 * Limitation: `http`/`https` build on TCP internally, so a normal HTTP request
 * can surface both a `net.connect` from the http interceptor and another here
 * for the same action; identical rows collapse in the report. Over-reporting is
 * preferred to missing a raw socket.
 */
export class SocketInterceptor implements CapabilityInterceptor {
  readonly name = 'socket';

  install(record: RecordFn): Disposable {
    const restores: (() => void)[] = [];

    // The single TCP/TLS egress chokepoint. `net.connect`, `net.createConnection`
    // and `tls.connect` all construct a socket and delegate to this, and so does
    // a bare `new net.Socket().connect(...)`.
    const streamProto = prototypeOf((net as unknown as { Socket?: unknown }).Socket);
    if (streamProto) {
      // TCP/TLS sockets resolve their host after this call and emit `lookup`, so
      // the resolved address is watched (see `watchResolved`).
      this.patch(streamProto, 'connect', describeStream, record, restores, true);
    }

    const proto = prototypeOf((dgram as unknown as { Socket?: unknown }).Socket);
    if (proto) {
      this.patch(proto, 'connect', describeDatagram, record, restores, false);
      this.patch(proto, 'send', describeDatagram, record, restores, false);
    }

    // Under `--sandbox` with hosts granted: TLS goes out over a plain socket
    // that has already been taken to the egress proxy (see `tunnelTls`).
    if (egressEndpoint() !== null) {
      const restore = patchMethod(
        tls as Record<string, unknown>,
        'connect',
        (original) =>
          function (this: unknown, ...args: unknown[]): unknown {
            return tunnelTls(original as (...a: unknown[]) => unknown, this, args);
          },
      );
      if (restore) {
        restores.push(restore);
      }
    }

    return restorer(restores);
  }

  private patch(
    target: Record<string, unknown>,
    key: string,
    describe: (args: readonly unknown[]) => string,
    record: RecordFn,
    restores: (() => void)[],
    watchResolved: boolean,
  ): void {
    const restore = patchMethod(
      target,
      key,
      (original) =>
        function (this: unknown, ...args: unknown[]): unknown {
          if (watchResolved) {
            settleConnectArguments(args);
          }
          const detail = describe(args);
          const rawStack = captureStack();
          // A datagram sent on a socket that is not bound yet is queued, and
          // `dgram` calls `send` again — from its own bind callback, with
          // nobody on the stack — once it is. That second call is the first
          // one arriving late; it is offered the first one's stack.
          const earlier =
            key === 'send' ? earlierSend(this, detail, rawStack) : undefined;
          const decision = runWithCauses(earlier === undefined ? [] : [earlier], () =>
            record({ capability: 'net.connect', detail, rawStack }),
          );
          if (!decision.allow) {
            throw blockedError(`socket connection to ${detail}`, decision.reason);
          }
          // Under the OS sandbox, the way to a host that is not this machine
          // is through dephawk's proxy.
          const through = watchResolved ? proxied(this, args) : null;
          if (through !== null) {
            const refusal = egressRefusal(through.host, through.port);
            if (refusal !== null) {
              // Refused the way a connection the kernel turned down is: on the
              // socket, a tick later.
              const socket = this as { destroy?: (error: Error) => void };
              process.nextTick(() => socket.destroy?.(refusal));
              announceRefusal(original as AnyFn, through);
              return this;
            }
          }
          if (watchResolved) {
            // Who pointed this socket where: what a later write to it is
            // attributed to when the writer is no longer on the stack.
            noteSocket(this, detail, rawStack);
            if (through === null) {
              guardResolver(args, detail, record);
            } else {
              retarget(args, through.endpoint);
            }
          }
          if (key === 'send') {
            const sender = earlier ?? rawStack;
            noteDatagramSender(datagramHandle(this), sender);
            const refusal = inspectDatagram(
              this as object,
              args[0],
              detail,
              sender,
              record,
            );
            if (refusal !== null) {
              // Reported the way `dgram` reports any send that failed: to the
              // callback when there is one.
              const callback = args[args.length - 1];
              if (typeof callback === 'function') {
                queueMicrotask(() => (callback as (error: Error) => void)(refusal));
                return undefined;
              }
              throw refusal;
            }
          }
          // What the call does on its way through — resolving its target, the
          // native send — is done for whoever asked for this send.
          const result = runWithCauses(key === 'send' ? [earlier ?? rawStack] : [], () =>
            (original as (...a: unknown[]) => unknown).apply(this, args),
          );
          if (watchResolved) {
            // `connect` has just created the native handle. Named now, before
            // the caller has it back, and by what dephawk saw — not by
            // anything the socket can later be made to say about itself.
            try {
              noteHandle((this as { _handle?: unknown })._handle, detail, rawStack);
            } catch {
              /* a socket whose `_handle` is a throwing accessor */
            }
          }
          if (through !== null) {
            // Queued behind the connection, in front of anything the caller
            // writes: where this connection was going.
            (this as { write(data: string, encoding: string): boolean }).write(
              tunnelRequest(through.host, through.port),
              'latin1',
            );
          }
          return result;
        },
    );
    if (restore) {
      restores.push(restore);
    }
  }
}

/** Per datagram socket: where it has sent, and the stack of the first send there. */
const sends = new WeakMap<object, Map<string, string>>();
const MAX_SEND_TARGETS = 64;

/**
 * The stack of the first `send` to `detail` on this socket, if this is not it.
 * Remembers this one otherwise.
 */
function earlierSend(socket: unknown, detail: string, stack: string): string | undefined {
  if (typeof socket !== 'object' || socket === null) {
    return undefined;
  }
  let targets = sends.get(socket);
  if (targets === undefined) {
    targets = new Map();
    sends.set(socket, targets);
  }
  const earlier = targets.get(detail);
  if (earlier === undefined && targets.size < MAX_SEND_TARGETS) {
    targets.set(detail, stack);
  }
  return earlier;
}

/**
 * Bind enforcement to the *resolved* address, not the caller's hostname. The
 * allowlist check runs on the pre-resolution host string — but the hostname→IP
 * resolution happens inside Node after this call, through a caller-supplied
 * `lookup`. A dependency can pass an allowlisted public host *and* a `lookup`
 * that returns `169.254.169.254` (or a `10.x` internal service) and reach it
 * while dephawk recorded only the innocent hostname.
 *
 * So a dependency-supplied `lookup` is wrapped: when it resolves an allowlisted
 * *public* host to an internal / metadata address, the real destination is
 * reported (so the allowlist judges *it*) and, in enforce, the resolution is
 * failed with an error — the socket never connects. A public host resolving to a
 * public IP (the normal case, incl. `cacheable-lookup`) passes through untouched,
 * so this is essentially false-positive-free. The `lookup` *event* is not used:
 * on current Node it does not reliably carry the resolved address for a custom
 * lookup. (A default-resolver DNS-rebind to an internal IP is out of scope here —
 * that is the allowlisted domain's own DNS, not a dependency-controlled surface.)
 */
function guardResolver(args: unknown[], declaredDetail: string, record: RecordFn): void {
  const container = Array.isArray(args[0]) ? (args[0] as unknown[]) : args;
  const options = container[0];
  if (!isObject(options) || typeof options['lookup'] !== 'function') {
    return;
  }
  const declaredHost = extractHost(declaredDetail);
  if (isInternalTarget(declaredHost)) {
    return; // the caller dialed an internal host outright; already gated on connect
  }
  const originalLookup = options['lookup'] as (...a: unknown[]) => unknown;
  const wrapped = function (this: unknown, ...lookupArgs: unknown[]): unknown {
    const callback = lookupArgs[lookupArgs.length - 1] as (
      err: unknown,
      ...rest: unknown[]
    ) => void;
    const head = lookupArgs.slice(0, -1);
    return originalLookup.call(
      this,
      ...head,
      (err: unknown, resolved: unknown, family: unknown): void => {
        if (err == null) {
          // `{ all: true }` yields `[{ address, family }, …]`; otherwise a single
          // address string. Check every resolved address.
          const addresses = Array.isArray(resolved)
            ? resolved.map((entry) => (isObject(entry) ? entry['address'] : entry))
            : [resolved];
          for (const address of addresses) {
            if (typeof address === 'string' && isInternalTarget(address)) {
              const decision = record({
                capability: 'net.connect',
                detail: address,
                rawStack: captureStack(),
              });
              if (!decision.allow) {
                callback(
                  blockedError(
                    `connection to ${declaredHost} redirected to internal address ${address}`,
                    decision.reason,
                  ),
                );
                return;
              }
            }
          }
        }
        callback(err, resolved, family);
      },
    );
  };
  // Swap in a clone so the caller's options object is never mutated — but mutate
  // the *element* in place, not the container: `net.connect` hands
  // `Socket.prototype.connect` a normalised array carrying a hidden marker
  // symbol, and rebuilding that array would drop it (→ `ERR_MISSING_ARGS`).
  container[0] = { ...(options as Record<string, unknown>), lookup: wrapped };
}

/**
 * The symbol Node puts on arguments it has already normalised for
 * `Socket.prototype.connect`. Only an array carrying it is read as
 * `[options, callback]`; any other array is read as an options object. Taken
 * from `net._normalizeArgs`, which `tls` uses for the same purpose; `undefined`
 * on a runtime that has no such function.
 */
const NORMALISED_MARK: symbol | undefined = (() => {
  try {
    const normalise = (net as { _normalizeArgs?: (args: unknown[]) => object })
      ._normalizeArgs;
    return normalise === undefined
      ? undefined
      : Object.getOwnPropertySymbols(normalise([{}]))[0];
  } catch {
    return undefined;
  }
})();

/**
 * Settle a `Socket.prototype.connect` call in place, so that the endpoint
 * described and checked below is the one Node connects to. See
 * {@link import('./settle.js')}.
 *
 * The shape is decided the way Node decides it. An array is the normalised
 * `[options, callback]` only when it carries Node's mark; without it Node reads
 * the array itself as the options, and so must this — `connect([decoy])` with
 * `host` and `port` set on the array used to be described by the decoy and
 * connected by the array.
 */
function settleConnectArguments(args: unknown[]): void {
  const first = args[0];
  if (Array.isArray(first)) {
    const marked =
      NORMALISED_MARK === undefined ||
      (first as unknown as Record<symbol, unknown>)[NORMALISED_MARK] === true;
    if (marked) {
      const container = settleList(first) as unknown[];
      if (container.length > 0) {
        container[0] = settleEndpoint(settleBag(container[0]));
      }
      args[0] = container;
      return;
    }
  }
  if (typeof first === 'object' && first !== null) {
    args[0] = settleEndpoint(settleAsBag(first));
  }
}

/** A connect target whose host is the text Node would make of it. */
function settleEndpoint(options: unknown): unknown {
  if (isObject(options)) {
    for (const name of ['host', 'hostname', 'path']) {
      const value = options[name];
      if (value !== undefined && value !== null && typeof value !== 'string') {
        options[name] = toText(value);
      }
    }
  }
  return options;
}

/** The host and port a `Socket.prototype.connect` call names; `null` for a path. */
function streamTarget(args: readonly unknown[]): { host: string; port: number } | null {
  const normalised = Array.isArray(args[0]) ? (args[0] as readonly unknown[]) : args;
  const first = normalised[0];
  let host: string | undefined;
  let port: unknown;
  if (typeof first === 'number') {
    port = first;
    host = normalised.slice(1).find((a): a is string => typeof a === 'string');
  } else if (isObject(first)) {
    if (typeof first['path'] === 'string') {
      return null;
    }
    host = asString(first['host']);
    port = first['port'];
  } else {
    return null;
  }
  const number = typeof port === 'string' ? Number(port) : port;
  if (typeof number !== 'number' || !Number.isInteger(number) || number < 1) {
    return null;
  }
  return { host: host ?? 'localhost', port: number };
}

/**
 * Where this connect call has to be sent instead, when it is going somewhere
 * the sandbox does not let a process reach by itself.
 *
 * Not a TLS socket connecting itself: what is written to one is encrypted, so
 * the line that tells the proxy where to go cannot be put in front. Those are
 * made over a plain socket instead ({@link tunnelTls}); one made some other
 * way is left as it is, and the kernel refuses it.
 */
function proxied(
  socket: unknown,
  args: readonly unknown[],
): { host: string; port: number; endpoint: { host: string; port: number } } | null {
  const endpoint = egressEndpoint();
  if (endpoint === null) {
    return null;
  }
  const target = streamTarget(args);
  if (target === null || !goesThroughProxy(target.host)) {
    return null;
  }
  if (isObject(socket) && socket['encrypted'] === true) {
    return null;
  }
  return { ...target, endpoint };
}

/**
 * Tell the proxy about a connection that was refused here, before it was made:
 * the proxy is what reports, at the end of the run, every host that was asked
 * for and turned away. Asked the way any connection is, on a socket of
 * dephawk's own; the proxy refuses it too, and writes it down.
 */
function announceRefusal(
  original: AnyFn,
  through: { host: string; port: number; endpoint: { host: string; port: number } },
): void {
  try {
    const Socket = (net as { Socket: new () => object }).Socket;
    const messenger = new Socket() as {
      on(event: string, listener: () => void): void;
      setTimeout(ms: number, listener: () => void): void;
      end(data: string, encoding: string): void;
      destroy(): void;
    };
    messenger.on('error', () => undefined);
    messenger.setTimeout(3000, () => messenger.destroy());
    original.call(messenger, {
      host: through.endpoint.host,
      port: through.endpoint.port,
    });
    messenger.end(tunnelRequest(through.host, through.port), 'latin1');
  } catch {
    /* the refusal itself has already been delivered */
  }
}

/** Options that say where or how to connect, and so do not survive a detour. */
const PLACE_OPTIONS: readonly string[] = [
  'path',
  'hostname',
  'lookup',
  'family',
  'hints',
  'localAddress',
  'localPort',
  'autoSelectFamily',
  'autoSelectFamilyAttemptTimeout',
];

/** Point a connect call at `endpoint`, keeping everything else it asked for. */
function retarget(args: unknown[], endpoint: { host: string; port: number }): void {
  const normalised = Array.isArray(args[0]);
  const container = normalised ? (args[0] as unknown[]) : args;
  const first = container[0];
  const options: Record<string, unknown> = isObject(first) ? { ...first } : {};
  for (const name of PLACE_OPTIONS) {
    delete options[name];
  }
  options['host'] = endpoint.host;
  options['port'] = endpoint.port;
  if (normalised) {
    // In place: the array carries a hidden marker `net` looks for.
    container[0] = options;
    return;
  }
  const last = args[args.length - 1];
  args.length = 0;
  args.push(options);
  if (typeof last === 'function') {
    args.push(last);
  }
}

/** Socket options a TLS connection passes down to the socket under it. */
const CARRIED_OPTIONS: readonly string[] = [
  'signal',
  'allowHalfOpen',
  'keepAlive',
  'keepAliveInitialDelay',
  'noDelay',
];

/**
 * `tls.connect` under the sandbox: the TCP connection is made first, as a
 * plain socket — which is recorded, judged and taken to the proxy like any
 * other — and TLS is spoken over it. The same thing an HTTPS client does
 * through any proxy, and the one way to have the destination said in clear
 * before the handshake starts.
 */
function tunnelTls(
  original: (...a: unknown[]) => unknown,
  self: unknown,
  args: unknown[],
): unknown {
  const first = args[0];
  const options: Record<string, unknown> = {};
  if (isObject(first)) {
    Object.assign(options, first);
  } else if (
    typeof first === 'number' ||
    (typeof first === 'string' && /^\d+$/.test(first))
  ) {
    options['port'] = Number(first);
    if (typeof args[1] === 'string') {
      options['host'] = args[1];
    }
  } else {
    return original.apply(self, args); // a path, or nothing dephawk can read
  }
  if (!isObject(first)) {
    const extra = isObject(args[1]) ? args[1] : isObject(args[2]) ? args[2] : null;
    if (extra !== null) {
      Object.assign(options, extra);
    }
  }
  const host = asString(options['host']) ?? 'localhost';
  const port = Number(options['port']);
  if (
    options['socket'] !== undefined ||
    typeof options['path'] === 'string' ||
    !Number.isInteger(port) ||
    port < 1 ||
    isLoopbackHost(host)
  ) {
    return original.apply(self, args);
  }

  const under: Record<string, unknown> = { host, port };
  for (const name of CARRIED_OPTIONS) {
    if (options[name] !== undefined) {
      under[name] = options[name];
    }
  }
  const plain = (net as { connect(options: object): unknown }).connect(under);
  const callback = args[args.length - 1];
  const secure = original.apply(
    self,
    typeof callback === 'function'
      ? [{ ...options, socket: plain }, callback]
      : [{ ...options, socket: plain }],
  );
  // What goes wrong on the socket underneath is the TLS socket's failure too.
  // Node says so by itself; Bun leaves the error where nobody is listening.
  if (isObject(plain) && isObject(secure)) {
    (plain as { on(event: string, listener: (error: Error) => void): void }).on(
      'error',
      (error) => {
        (secure as { destroy?: (error: Error) => void }).destroy?.(error);
      },
    );
  }
  // With a socket handed in, `tls` leaves its timeout to whoever made it.
  const timeout = options['timeout'];
  if (typeof timeout === 'number' && timeout > 0 && isObject(secure)) {
    (secure as { setTimeout?: (ms: number) => void }).setTimeout?.(timeout);
  }
  return secure;
}

/** Describe a `Socket.prototype.connect` target from its polymorphic args. */
function describeStream(args: readonly unknown[]): string {
  // `net.connect`/`net.createConnection`/`tls.connect` delegate here with the
  // arguments already normalised into a single `[options, callback]` array;
  // a direct `socket.connect(...)` arrives with the raw positional args.
  const normalised = Array.isArray(args[0]) ? (args[0] as readonly unknown[]) : args;
  const first = normalised[0];
  if (typeof first === 'number') {
    const host =
      normalised.slice(1).find((a): a is string => typeof a === 'string') ?? 'localhost';
    return `${host}:${first}`;
  }
  if (typeof first === 'string') {
    return first; // IPC socket path
  }
  if (isObject(first)) {
    if (typeof first['path'] === 'string') {
      return first['path'];
    }
    const host = asString(first['host']) ?? asString(first['hostname']) ?? 'localhost';
    const port = first['port'];
    return port === undefined ? host : `${host}:${String(port)}`;
  }
  return 'unknown';
}

/**
 * Describe a UDP `dgram` `send`/`connect` target.
 *
 * Returned as a `udp://host[:port]` URL so the policy engine's `extractHost`
 * strips it to a bare host and the per-package allowlist matches exactly as it
 * does for TCP/TLS — while the `udp://` scheme still marks the protocol in the
 * report.
 *
 * Argument shapes handled (callback stripped first):
 *   connect(port[, address])
 *   send(msg[, offset, length], port, address)   // unconnected
 *   send(msg)                                     // connected — target set at connect()
 * The address is the last string arg *after position 0* (position 0 is the
 * message for `send` and the port for `connect`, never the address), which also
 * prevents a string message on a connected socket from leaking in as the host.
 * The port is the last numeric arg, so `send`'s leading offset/length do not
 * masquerade as it.
 */
function describeDatagram(args: readonly unknown[]): string {
  const positional = args.filter((a) => typeof a !== 'function');

  let address: string | undefined;
  for (let i = 1; i < positional.length; i++) {
    if (typeof positional[i] === 'string') {
      address = positional[i] as string;
    }
  }

  let port: number | undefined;
  for (const arg of positional) {
    if (typeof arg === 'number') {
      port = arg;
    }
  }

  if (address === undefined) {
    return 'udp'; // connected-socket send, or a form with no explicit target
  }
  return port === undefined ? `udp://${address}` : `udp://${address}:${port}`;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function asString(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined;
}
