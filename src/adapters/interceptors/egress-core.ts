import {
  createCarry,
  type FingerprintMatch,
  type ScanCarry,
} from '../../domain/fingerprint.js';
import { formatFlow } from '../../domain/flow.js';
import { runWithCauses } from '../attribution/scheduling-context.js';
import { blockedError, report, type RecordFn } from './support.js';
import { scanOutbound } from './taint.js';

/**
 * The part every outbound sink shares: scan some data on its way out of the
 * process, and if a secret is in it, record the flow once per connection and
 * say whether it may go.
 *
 * A sink is anything that can name the connection it is writing to (`key`, an
 * object whose identity *is* the connection), hand over the data, and say where
 * that connection leads. The streams of `node:net`, the native handles beneath
 * them, datagrams, HTTP/2 streams, `fetch` and `WebSocket` are all sinks.
 */

/**
 * Flows already judged on a connection: null when allowed, otherwise why not.
 * One event per secret per connection — a client that sends its token in every
 * request on a kept-alive socket is one finding, not thousands. Keyed by the
 * whole flow, not the secret alone: a datagram socket has as many destinations
 * as it is given, and an answer for one is not an answer for the next.
 */
type Verdicts = Map<string, string | null>;

let carries = new WeakMap<object, ScanCarry>();
let verdicts = new WeakMap<object, Verdicts>();

/** Forget every connection's state. Called when tracking stops. */
export function resetEgressState(): void {
  carries = new WeakMap();
  verdicts = new WeakMap();
}

/** A refusal that drops the data without failing the stream. */
export class DroppedWrite extends Error {}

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

/** What a sink knows about the connection it is writing to. */
export interface SinkContext {
  /** Where the bytes go — computed only when a secret was found. */
  destination(): string;
  /**
   * Stacks of whoever may be behind the write, most specific first. Offered to
   * attribution when the live stack names nobody.
   */
  writers?(destination: string): readonly string[];
  /**
   * False for data that is one whole message (a datagram, a header value): the
   * tail of one is not the start of the next.
   */
  readonly continuous?: boolean;
}

/**
 * Scan `chunks`, about to leave through the connection `key`. Returns why they
 * must not, or null. Each chunk is a string, a byte array, or a `{ chunk }`
 * wrapper of either; anything else is skipped.
 */
export function inspectOutbound(
  key: object,
  chunks: readonly unknown[],
  record: RecordFn,
  context: SinkContext,
): Error | null {
  let carry: ScanCarry | undefined;
  if (context.continuous !== false) {
    carry = carries.get(key);
    if (carry === undefined) {
      carry = createCarry();
      carries.set(key, carry);
    }
  }

  let matches: FingerprintMatch[] | null = null;
  for (const entry of chunks) {
    const data = payloadOf(entry);
    if (data === null) {
      continue;
    }
    const found = scanOutbound(data, carry);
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
    return judge(key, matches, record, context);
  } finally {
    judging -= 1;
  }
}

function judge(
  key: object,
  matches: readonly FingerprintMatch[],
  record: RecordFn,
  context: SinkContext,
): Error | null {
  const destination = context.destination();
  let known = verdicts.get(key);
  if (known === undefined) {
    known = new Map();
    verdicts.set(key, known);
  }

  for (const match of matches) {
    const flow = formatFlow(match.label, destination);
    let reason = known.get(flow);
    if (reason === undefined) {
      const causes = context.writers?.(destination) ?? [];
      const decision = runWithCauses(causes, () => report(record, 'data.egress', flow));
      reason = decision.allow ? null : decision.reason;
      known.set(flow, reason);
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

function payloadOf(entry: unknown): string | Uint8Array | null {
  if (typeof entry === 'string' || entry instanceof Uint8Array) {
    return entry;
  }
  if (entry instanceof ArrayBuffer) {
    return new Uint8Array(entry);
  }
  if (ArrayBuffer.isView(entry)) {
    return new Uint8Array(entry.buffer, entry.byteOffset, entry.byteLength);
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

/** `host:port` with an IPv6 literal bracketed. */
export function hostPort(host: string, port: unknown): string {
  const shown = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
  return typeof port === 'number' && port > 0 ? `${shown}:${port}` : shown;
}

/**
 * The native handle under a `dgram` socket. Node keeps it in a state object
 * behind a private symbol; there is no public way to reach it.
 */
export function datagramHandle(socket: unknown): object | undefined {
  if (typeof socket !== 'object' || socket === null) {
    return undefined;
  }
  try {
    for (const symbol of Object.getOwnPropertySymbols(socket)) {
      const state: unknown = (socket as Record<symbol, unknown>)[symbol];
      if (typeof state === 'object' && state !== null) {
        const handle = (state as { handle?: unknown }).handle;
        if (typeof handle === 'object' && handle !== null) {
          return handle;
        }
      }
    }
  } catch {
    /* an exotic socket: its sends are attributed by the live stack alone */
  }
  return undefined;
}
