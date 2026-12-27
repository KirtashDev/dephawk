import type { CapabilityInterceptor, Disposable } from '../../application/ports.js';
import {
  blockedError,
  captureStack,
  noteSurface,
  patchMethod,
  restorer,
  type RecordFn,
  loadBuiltin,
} from './support.js';
import { inspectFetch, inspectWebSocketOpen } from './egress-api.js';
import {
  fetchJudgingRedirects,
  fetchOptions,
  followsRedirects,
} from './fetch-redirects.js';
import { genuineHref, hasOwnKeys, settleOwn, toText } from './settle.js';
import { noteRequest } from './taint.js';
import { extractHost } from '../../domain/host.js';

const http = loadBuiltin('node:http');
const https = loadBuiltin('node:https');

/** The runtime's own URL parser, taken before any dependency could swap it. */
const RuntimeURL = URL;

/**
 * An address as the runtime will read it — when that is not what its text says.
 *
 * The policy reads the host out of the text (`extractHost`); the runtime parses
 * the same text itself, and knows forms a small reader does not: `https:host`
 * with no slashes, a host written in percent-escapes or as one number
 * (`http://2852039166/` is `169.254.169.254`). Where the two name different
 * hosts, the runtime's reading is the one that connects, so it is the one
 * described, judged and reported.
 *
 * Where they agree — every ordinary address — the text is left exactly as
 * written: reports, baselines and policies drafted from them do not change.
 * Text the runtime cannot parse on its own is left as written too. That
 * includes a relative address (`/path`, which Deno resolves against
 * `--location`): `globalThis.location` is something a dependency can write, so
 * it is not asked, and such an address names no host a rule could allow.
 */
export function asTheRuntimeReads(address: string): string {
  let parsed: URL;
  try {
    parsed = new RuntimeURL(address);
  } catch {
    return address;
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  if (host.length === 0) {
    return address;
  }
  // A backslash, a tab or a line break: read correctly here, but text that
  // says something else to a person and to anything simpler that reads it
  // after — `http://host:80\\@other/` looks like a password for `other`.
  const plain = !/[\\\t\n\r]/.test(address);
  return plain && extractHost(address) === host ? address : parsed.href;
}

/**
 * Intercepts outbound connections: `http`/`https` `request`/`get`, and global
 * `fetch`. Every connection is recorded (they are infrequent and high-signal),
 * with the target URL/host as the detail so the policy engine can allowlist it.
 *
 * Limitation: raw `net.Socket` connections and native TLS clients that bypass
 * these entrypoints are not covered; `import { request } from 'http'` named
 * bindings captured before install escape patching.
 */
export interface NetInterceptorOptions {
  /**
   * Follow a `fetch`'s redirects here, judging each hop, instead of leaving
   * them to the runtime. Defaults to where `fetch` is native — Bun and Deno —
   * and nothing under it would see the second request. On Node every hop opens
   * a socket of its own, which the socket interceptor judges.
   */
  readonly judgeRedirects?: boolean;
}

/** Whether `fetch` is the runtime's own, with no `node:net` socket under it. */
function fetchIsNative(): boolean {
  return (
    typeof (globalThis as { Deno?: unknown }).Deno !== 'undefined' ||
    typeof (process.versions as { bun?: string }).bun === 'string'
  );
}

export class NetInterceptor implements CapabilityInterceptor {
  readonly name = 'net';
  private readonly judgeRedirects: boolean;

  constructor(options: NetInterceptorOptions = {}) {
    this.judgeRedirects = options.judgeRedirects ?? fetchIsNative();
  }

  install(record: RecordFn): Disposable {
    const restores: (() => void)[] = [];
    const judgeRedirects = this.judgeRedirects;

    for (const [mod, secure] of [
      [http, false],
      [https, true],
    ] as const) {
      for (const key of ['request', 'get'] as const) {
        const restore = patchMethod(
          mod as unknown as Record<string, unknown>,
          key,
          (original) =>
            (...args: unknown[]): unknown => {
              settleRequestArguments(args);
              const detail = describeHttp(args, secure);
              const rawStack = captureStack();
              const decision = record({ capability: 'net.connect', detail, rawStack });
              if (!decision.allow) {
                throw blockedError(`connection to ${detail}`, decision.reason);
              }
              const request: unknown = original(...args);
              // Remembered so the body, which `http` writes to the socket
              // later and from nobody's stack, still has an author.
              noteRequest(request, detail, rawStack);
              return request;
            },
        );
        if (restore) {
          restores.push(restore);
        }
      }
    }

    const globalObj = globalThis as { fetch?: typeof fetch };
    const originalFetch = globalObj.fetch;
    if (typeof originalFetch === 'function') {
      const patchedFetch = ((given: unknown, init?: unknown) => {
        // Rejected like any other bad argument to `fetch`, never thrown.
        let input: unknown;
        try {
          input = settleFetchInput(given);
        } catch (error) {
          return Promise.reject(
            error instanceof Error ? error : new Error(String(error)),
          );
        }
        const detail = describeFetch(input);
        const rawStack = captureStack();
        const decision = record({ capability: 'net.connect', detail, rawStack });
        if (!decision.allow) {
          return Promise.reject(blockedError(`fetch to ${detail}`, decision.reason));
        }
        noteRequest(null, detail, rawStack);
        const send = originalFetch as (i: unknown, n?: unknown) => Promise<Response>;

        // Where the runtime would follow a redirect by itself and nothing
        // under `fetch` would see the second request, the hops are made here:
        // each address judged, by the caller's own stack, before it is asked
        // for. See `fetch-redirects.ts`.
        if (judgeRedirects) {
          let options: Record<string, unknown> | null;
          try {
            options = fetchOptions(init);
          } catch (error) {
            return Promise.reject(
              error instanceof Error ? error : new Error(String(error)),
            );
          }
          if (options !== null && followsRedirects(input, options)) {
            const refusal = inspectFetch(input, options, detail, record);
            if (refusal !== null) {
              return Promise.reject(refusal);
            }
            return fetchJudgingRedirects(send, input, options, (address, hop) => {
              const verdict = record({
                capability: 'net.connect',
                detail: address,
                rawStack,
              });
              if (!verdict.allow) {
                return blockedError(`redirect to ${address}`, verdict.reason);
              }
              noteRequest(null, address, rawStack);
              return inspectFetch(address, hop, address, record);
            });
          }
        }

        // Where `fetch` is native (Bun, Deno) this is the only place its
        // headers and body can be read; on Node the socket sees them too.
        const refusal = inspectFetch(input, init, detail, record);
        if (refusal !== null) {
          return Promise.reject(refusal);
        }
        return send(input, init);
      }) as typeof fetch;
      globalObj.fetch = patchedFetch;
      restores.push(
        noteSurface('globalThis.fetch', () => globalObj.fetch === patchedFetch),
      );
      restores.push(() => {
        globalObj.fetch = originalFetch;
      });
    }

    // A native WebSocket (Bun, Deno) opens a connection no `node:net` socket
    // carries. The constructor is wrapped rather than replaced, so
    // `instanceof`, subclassing and the static constants keep working.
    const socketGlobal = globalThis as { WebSocket?: unknown };
    const OriginalWebSocket = socketGlobal.WebSocket;
    if (typeof OriginalWebSocket === 'function') {
      const patchedWebSocket: unknown = new Proxy(OriginalWebSocket, {
        construct(target, args: unknown[], newTarget): object {
          // The address as text, once: the constructor would otherwise ask the
          // caller's object for it again.
          const address = genuineHref(args[0]) ?? String(args[0]);
          args[0] = address;
          const detail = asTheRuntimeReads(address);
          const decision = record({
            capability: 'net.connect',
            detail,
            rawStack: captureStack(),
          });
          if (!decision.allow) {
            throw blockedError(`WebSocket to ${detail}`, decision.reason);
          }
          const refusal = inspectWebSocketOpen(args, record);
          if (refusal !== null) {
            throw refusal;
          }
          return Reflect.construct(target, args, newTarget) as object;
        },
      });
      socketGlobal.WebSocket = patchedWebSocket;
      restores.push(
        noteSurface(
          'globalThis.WebSocket',
          () => socketGlobal.WebSocket === patchedWebSocket,
        ),
      );
      restores.push(() => {
        socketGlobal.WebSocket = OriginalWebSocket;
      });
    }

    return restorer(restores);
  }
}

/**
 * Settle the arguments of `http.request`/`get` in place. See
 * {@link import('./settle.js')}.
 *
 * A real `URL` is left alone unless something has been put on it — properties
 * of its own would be read by Node in place of the address it holds — and then
 * a clean one with that address takes its place. Options are copied the way
 * `http` itself copies them: own enumerable properties, once.
 */
function settleRequestArguments(args: unknown[]): void {
  for (let index = 0; index < Math.min(args.length, 2); index += 1) {
    const arg = args[index];
    if (typeof arg !== 'object' || arg === null) {
      continue;
    }
    const href = genuineHref(arg);
    if (href === undefined) {
      args[index] = settleOwn(arg);
    } else if (hasOwnKeys(arg)) {
      args[index] = new URL(href);
    }
  }
}

const requestUrlGetter = Object.getOwnPropertyDescriptor(
  (globalThis as { Request?: { prototype: object } }).Request?.prototype ?? {},
  'url',
)?.get;

/** The address a real `Request` holds, or `undefined` for anything else. */
function genuineRequestUrl(value: unknown): string | undefined {
  if (requestUrlGetter === undefined) {
    return undefined;
  }
  try {
    const url: unknown = Reflect.apply(requestUrlGetter, value, []);
    return typeof url === 'string' ? url : undefined;
  } catch {
    return undefined;
  }
}

/**
 * What `fetch` is given, as something that will not answer differently when
 * `fetch` reads it: a string stays, a `URL` becomes its address, a real
 * `Request` is kept (its address is held where a property cannot reach), and
 * any other object becomes the string `fetch` would have made of it.
 */
function settleFetchInput(input: unknown): unknown {
  if (typeof input !== 'object' || input === null) {
    return input;
  }
  const href = genuineHref(input);
  if (href !== undefined) {
    return href;
  }
  return genuineRequestUrl(input) === undefined ? toText(input) : input;
}

function describeHttp(args: readonly unknown[], secure: boolean): string {
  const first = args[0];
  if (typeof first === 'string') {
    return asTheRuntimeReads(first);
  }
  if (first instanceof URL) {
    return first.href;
  }
  if (isObject(first)) {
    const proto = asString(first['protocol']) ?? (secure ? 'https:' : 'http:');
    const host = asString(first['hostname']) ?? asString(first['host']) ?? 'localhost';
    const path = asString(first['path']) ?? '/';
    return `${proto}//${host}${path}`;
  }
  return secure ? 'https://unknown' : 'http://unknown';
}

function describeFetch(input: unknown): string {
  if (typeof input === 'string') {
    return asTheRuntimeReads(input);
  }
  if (input instanceof URL) {
    return input.href;
  }
  const url = genuineRequestUrl(input);
  return url ?? 'unknown';
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function asString(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined;
}
