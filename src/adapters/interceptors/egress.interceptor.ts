import type { CapabilityInterceptor, Disposable } from '../../application/ports.js';
import {
  createCarry,
  type FingerprintMatch,
  type ScanCarry,
} from '../../domain/fingerprint.js';
import { dnsDestination, formatFlow } from '../../domain/flow.js';
import { runWithCauses } from '../attribution/scheduling-context.js';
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
import { scanOutbound, socketTarget, startTaint, tracking, writersOf } from './taint.js';

const net = loadBuiltin('node:net');

/** What is remembered about one stream between writes. */
interface StreamState {
  /** The stream's last few bytes, so a secret split across writes is one run. */
  readonly carry: ScanCarry;
  /**
   * Sources already judged on this stream: null when allowed, otherwise why
   * not. One event per secret per connection — a client that sends its token
   * in every request on a kept-alive socket is one finding, not thousands.
   */
  verdicts: Map<string, string | null> | null;
}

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
 * Not seen here: HTTP/2 (its frames are written natively, below any JavaScript
 * stream), UDP, and the native `fetch` and `WebSocket` of Bun and Deno.
 */
export class EgressInterceptor implements CapabilityInterceptor {
  readonly name = 'egress';

  install(record: RecordFn): Disposable {
    const restores: (() => void)[] = [];
    // Before the env interceptor in the install order, so this is still the
    // real environment.
    const stop = startTaint(process.env);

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
              const refusal = inspect(this, [chunk], record);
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
              const refusal = inspect(this, chunks as unknown[], record);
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

    restores.push(stop);
    return restorer(restores);
  }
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

const states = new WeakMap<object, StreamState>();

/**
 * How many judgements are in progress, one inside another. Judging reads
 * properties of the stream and calls the recorder, and either can be made to
 * write to a socket in turn — a reporter that ships events over HTTP, or a
 * getter planted on the stream. Such a write is scanned like any other; it is
 * never waved through for being re-entrant, which would make "write it from
 * inside dephawk's own judgement" a way past. Only the nesting is bounded.
 */
let judging = 0;
const MAX_NESTED_JUDGEMENTS = 8;

/**
 * Scan what is about to be written to `stream`. Returns why it must not be, or
 * null. `chunks` holds strings, byte arrays, or `{ chunk }` wrappers of either.
 */
function inspect(
  stream: object,
  chunks: readonly unknown[],
  record: RecordFn,
): Error | null {
  let state = states.get(stream);
  if (state === undefined) {
    state = { carry: createCarry(), verdicts: null };
    states.set(stream, state);
  }

  let matches: FingerprintMatch[] | null = null;
  for (const entry of chunks) {
    const data = payloadOf(entry);
    if (data === null) {
      continue;
    }
    const found = scanOutbound(data, state.carry);
    if (found.length > 0) {
      (matches ??= []).push(...found);
    }
  }
  if (matches === null) {
    return null;
  }

  if (judging >= MAX_NESTED_JUDGEMENTS) {
    // Nothing legitimate gets here: it takes a secret written from inside the
    // judgement of a secret, eight deep. Refused in every mode rather than let
    // through unjudged.
    return blockedError(
      'sending a secret',
      'written from inside the inspection of another write',
    );
  }
  judging += 1;
  try {
    return judge(stream, state, matches, record);
  } finally {
    judging -= 1;
  }
}

function judge(
  stream: object,
  state: StreamState,
  matches: readonly FingerprintMatch[],
  record: RecordFn,
): Error | null {
  const destination = destinationOf(stream);
  const verdicts = (state.verdicts ??= new Map<string, string | null>());

  for (const match of matches) {
    let reason = verdicts.get(match.label);
    if (reason === undefined) {
      const decision = runWithCauses(writersOf(stream, destination), () =>
        report(record, 'data.egress', formatFlow(match.label, destination)),
      );
      reason = decision.allow ? null : decision.reason;
      verdicts.set(match.label, reason);
    }
    if (reason !== null) {
      const error = blockedError(`sending ${match.label} to ${destination}`, reason);
      // The process's own output is not something to tear down: the write is
      // dropped and the stream lives.
      return isLocal(destination) ? new DroppedWrite(error.message) : error;
    }
  }
  return null;
}

/** A refusal that drops the data without failing the stream. */
class DroppedWrite extends Error {}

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

function payloadOf(entry: unknown): string | Uint8Array | null {
  if (typeof entry === 'string' || entry instanceof Uint8Array) {
    return entry;
  }
  if (typeof entry === 'object' && entry !== null) {
    const chunk = (entry as { chunk?: unknown }).chunk;
    if (typeof chunk === 'string' || chunk instanceof Uint8Array) {
      return chunk;
    }
  }
  return null;
}

function isLocal(destination: string): boolean {
  return destination === 'stdout' || destination === 'stderr' || destination === 'pipe';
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
