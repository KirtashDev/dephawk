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
import { noteRequest } from './taint.js';

const http = loadBuiltin('node:http');
const https = loadBuiltin('node:https');

/**
 * Intercepts outbound connections: `http`/`https` `request`/`get`, and global
 * `fetch`. Every connection is recorded (they are infrequent and high-signal),
 * with the target URL/host as the detail so the policy engine can allowlist it.
 *
 * Limitation: raw `net.Socket` connections and native TLS clients that bypass
 * these entrypoints are not covered; `import { request } from 'http'` named
 * bindings captured before install escape patching.
 */
export class NetInterceptor implements CapabilityInterceptor {
  readonly name = 'net';

  install(record: RecordFn): Disposable {
    const restores: (() => void)[] = [];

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
      const patchedFetch = ((input: unknown, init?: unknown) => {
        const detail = describeFetch(input);
        const rawStack = captureStack();
        const decision = record({ capability: 'net.connect', detail, rawStack });
        if (!decision.allow) {
          return Promise.reject(blockedError(`fetch to ${detail}`, decision.reason));
        }
        noteRequest(null, detail, rawStack);
        // Where `fetch` is native (Bun, Deno) this is the only place its
        // headers and body can be read; on Node the socket sees them too.
        const refusal = inspectFetch(input, init, detail, record);
        if (refusal !== null) {
          return Promise.reject(refusal);
        }
        return (originalFetch as (i: unknown, n?: unknown) => Promise<Response>)(
          input,
          init,
        );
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
          const detail = args[0] instanceof URL ? args[0].href : String(args[0]);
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

function describeHttp(args: readonly unknown[], secure: boolean): string {
  const first = args[0];
  if (typeof first === 'string') {
    return first;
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
    return input;
  }
  if (input instanceof URL) {
    return input.href;
  }
  if (isObject(input)) {
    const url = asString(input['url']);
    if (url !== undefined) {
      return url;
    }
  }
  return 'unknown';
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function asString(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined;
}
