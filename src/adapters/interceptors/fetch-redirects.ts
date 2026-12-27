/**
 * A `fetch` whose redirects are followed here, one judged hop at a time.
 *
 * A network rule is about where a package connects, and `fetch` is asked for
 * one address. If the server answers `302` with another, the runtime goes
 * there by itself. On Node that second request opens a socket, and the socket
 * is judged by the host it is for. Where `fetch` is native (Bun, Deno) no
 * socket of `node:net` carries it: a package allowed one host could ask it for
 * a redirect and arrive anywhere, with nothing in between to say no.
 *
 * So there the request is made with `redirect: 'manual'`, and when the answer
 * is a redirect the next address is judged like the first before it is asked
 * for. What happens between hops is what the Fetch standard says and what
 * Node, Bun and Deno were each measured doing (`docs/adr/0024`):
 *
 *  - `301`/`302` turn a `POST` into a `GET`, `303` turns anything but
 *    `GET`/`HEAD` into a `GET`; the body and the headers describing it go.
 *  - `307`/`308` send the same method and body again. A body that is a stream
 *    cannot be sent twice: the fetch fails, as it does natively.
 *  - A hop to another origin loses `Authorization`, `Cookie` and
 *    `Proxy-Authorization`.
 *  - Twenty redirects (126 on Bun, as Bun does), then failure. Only `http:`
 *    and `https:`.
 *
 * A response that is not a redirect — nearly all of them — is the runtime's
 * own response to the caller's own request, returned untouched.
 */

/** The runtime's own classes, taken before any dependency could swap them. */
const RuntimeURL = URL;
const RuntimeHeaders = (globalThis as { Headers?: typeof Headers }).Headers;

const requestPrototype: object =
  (globalThis as { Request?: { prototype: object } }).Request?.prototype ?? {};

type RequestField = 'url' | 'method' | 'headers' | 'redirect' | 'signal' | 'body';

const requestGetters: Record<RequestField, (() => unknown) | undefined> = {
  url: getterOf('url'),
  method: getterOf('method'),
  headers: getterOf('headers'),
  redirect: getterOf('redirect'),
  signal: getterOf('signal'),
  body: getterOf('body'),
};

const requestClone: unknown = (requestPrototype as { clone?: unknown }).clone;
const requestBytes: unknown = (requestPrototype as { arrayBuffer?: unknown }).arrayBuffer;

function getterOf(name: string): (() => unknown) | undefined {
  return Object.getOwnPropertyDescriptor(requestPrototype, name)?.get as
    (() => unknown) | undefined;
}

/**
 * What a real `Request` holds, read through the class's own getter — which a
 * property put on the object cannot shadow. `undefined` for anything else.
 */
function requestField(request: unknown, name: RequestField): unknown {
  const getter = requestGetters[name];
  if (getter === undefined) {
    return undefined;
  }
  try {
    return Reflect.apply(getter, request, []);
  } catch {
    return undefined;
  }
}

/** A request is made; `init` is ours, never the caller's object. */
export type Send = (input: unknown, init: Record<string, unknown>) => Promise<Response>;

/**
 * Asked before each hop with the address it goes to and the request as it
 * will be made. Returns the error to fail the fetch with, or null.
 */
export type JudgeHop = (address: string, init: Record<string, unknown>) => Error | null;

const REDIRECT_STATUS: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);
/**
 * How many redirects are followed before the fetch fails: twenty, by the
 * standard and on Deno (and Node); Bun follows 126.
 */
const MAX_REDIRECTS =
  typeof (process.versions as { bun?: string }).bun === 'string' ? 126 : 20;

/** Headers that describe a body: dropped with it. */
const BODY_HEADERS = [
  'content-encoding',
  'content-language',
  'content-location',
  'content-type',
  'content-length',
] as const;

/** Headers that are for one origin: dropped when a hop leaves it. */
const CREDENTIAL_HEADERS = ['authorization', 'cookie', 'proxy-authorization'] as const;

/**
 * What `fetch` reads from its second argument when that is not a plain object
 * — `fetch(url, aRequest)` is the usual case — where the members are accessors
 * on a prototype and a spread copies none of them.
 */
const INIT_MEMBERS = [
  'method',
  'headers',
  'body',
  'signal',
  'redirect',
  'credentials',
  'mode',
  'cache',
  'referrer',
  'referrerPolicy',
  'integrity',
  'keepalive',
  'duplex',
  'priority',
  'client',
  'proxy',
  'tls',
  'unix',
  'verbose',
  'timeout',
  'decompress',
] as const;

/**
 * The options of a `fetch`, as an object of our own: each member read once, so
 * what is judged is what is sent (see `settle.ts`), and so one of them can be
 * changed without writing on the caller's object.
 *
 * `null` for a second argument that is not options at all — the runtime is
 * left to refuse it.
 */
export function fetchOptions(init: unknown): Record<string, unknown> | null {
  if (init === undefined || init === null) {
    return {};
  }
  if (typeof init !== 'object') {
    return null;
  }
  const given = init as Record<string, unknown>;
  const copy: Record<string, unknown> = { ...given };
  const prototype: unknown = Object.getPrototypeOf(init);
  if (prototype !== Object.prototype && prototype !== null) {
    for (const name of INIT_MEMBERS) {
      if (!(name in copy)) {
        const value = given[name];
        if (value !== undefined) {
          copy[name] = value;
        }
      }
    }
  }
  return copy;
}

/**
 * Whether the runtime would follow a redirect for this request by itself:
 * `redirect` is `follow`, said or by default. `manual` and `error` already
 * stop at the first answer, and are left to the runtime.
 */
export function followsRedirects(
  input: unknown,
  options: Readonly<Record<string, unknown>>,
): boolean {
  const mode = options['redirect'] ?? requestField(input, 'redirect') ?? 'follow';
  return mode === 'follow';
}

const carriesBody = (method: string): boolean => {
  const upper = method.toUpperCase();
  return upper !== 'GET' && upper !== 'HEAD';
};

/** A body the runtime can be given again: text, bytes, a form. Not a stream. */
function canBeSentAgain(body: unknown): boolean {
  return (
    body === null ||
    body === undefined ||
    typeof body === 'string' ||
    body instanceof ArrayBuffer ||
    ArrayBuffer.isView(body) ||
    body instanceof URLSearchParams ||
    (typeof Blob === 'function' && body instanceof Blob) ||
    (typeof FormData === 'function' && body instanceof FormData)
  );
}

/** Let go of a body nobody will read: a redirect's, or a copy never needed. */
function discard(holder: unknown, read: (value: unknown) => unknown): void {
  try {
    const body = read(holder) as { cancel?: () => Promise<unknown> } | null | undefined;
    if (body !== null && body !== undefined && typeof body.cancel === 'function') {
      void body.cancel().catch(() => undefined);
    }
  } catch {
    /* already read, already locked: nothing held */
  }
}

const discardResponse = (response: Response): void => {
  discard(response, (value) => (value as Response).body);
};

const discardRequest = (request: unknown): void => {
  if (request !== null) {
    discard(request, (value) => requestField(value, 'body'));
  }
};

/** The final response says it was reached through a redirect, as natively. */
function markRedirected(response: Response): Response {
  try {
    Object.defineProperty(response, 'redirected', { value: true, configurable: true });
  } catch {
    /* a frozen response keeps its own answer */
  }
  return response;
}

/**
 * Make the request, and follow its redirects only as far as `judge` allows.
 *
 * `input` is a string or a real `Request`; `options` is {@link fetchOptions}'s
 * copy, for a request {@link followsRedirects} says would be followed.
 */
export async function fetchJudgingRedirects(
  send: Send,
  input: unknown,
  options: Readonly<Record<string, unknown>>,
  judge: JudgeHop,
): Promise<Response> {
  const request = typeof input === 'string' ? null : input;
  let current: URL;
  try {
    current = new RuntimeURL(
      String(request === null ? input : requestField(request, 'url')),
    );
  } catch {
    // Not an address the runtime's parser reads by itself (a relative one, on
    // Deno with `--location`): there is no host here to compare a hop with.
    return send(input, { ...options });
  }
  if (RuntimeHeaders === undefined) {
    return send(input, { ...options });
  }

  let method = String(
    options['method'] ??
      (request === null ? 'GET' : (requestField(request, 'method') ?? 'GET')),
  );
  const ownBody = options['body'] !== undefined && options['body'] !== null;

  // A `Request` gives its body up once. If a 307 or 308 comes, the same body
  // has to go again, so a copy is taken before the first send — only where
  // there can be a body, and let go of as soon as the answer is not a redirect.
  let spare: unknown = null;
  if (
    request !== null &&
    !ownBody &&
    carriesBody(method) &&
    typeof requestClone === 'function'
  ) {
    try {
      spare = Reflect.apply(requestClone, request, []);
    } catch {
      spare = null; // its body is used already: the runtime will say so
    }
  }
  const release = (): void => {
    discardRequest(spare);
    spare = null;
  };

  let response: Response;
  try {
    response = await send(input, { ...options, redirect: 'manual' });
  } catch (error) {
    release();
    throw error;
  }

  let headers: Headers | null = null;
  // `undefined`: a `Request`'s own body, not looked at until it is needed.
  let body: unknown = ownBody ? options['body'] : request === null ? null : undefined;

  for (let followed = 0; ; followed += 1) {
    const location = REDIRECT_STATUS.has(response.status)
      ? response.headers.get('location')
      : null;
    if (location === null) {
      release();
      return followed === 0 ? response : markRedirected(response);
    }

    let next: URL;
    try {
      if (followed >= MAX_REDIRECTS) {
        throw new TypeError(`fetch failed: more than ${String(MAX_REDIRECTS)} redirects`);
      }
      next = new RuntimeURL(location, current);
      if (next.protocol !== 'http:' && next.protocol !== 'https:') {
        throw new TypeError('fetch failed: redirect to an address that is not http(s)');
      }
      headers ??= new RuntimeHeaders(
        (options['headers'] ??
          (request === null ? undefined : requestField(request, 'headers')) ??
          undefined) as ConstructorParameters<typeof Headers>[0],
      );

      const status = response.status;
      const upper = method.toUpperCase();
      if (
        ((status === 301 || status === 302) && upper === 'POST') ||
        (status === 303 && upper !== 'GET' && upper !== 'HEAD')
      ) {
        method = 'GET';
        body = null;
        release();
        for (const name of BODY_HEADERS) {
          headers.delete(name);
        }
      } else if (carriesBody(method)) {
        if (body === undefined) {
          const copy = spare;
          spare = null;
          body =
            copy === null || requestField(copy, 'body') === null
              ? null
              : typeof requestBytes === 'function'
                ? await (Reflect.apply(requestBytes, copy, []) as Promise<ArrayBuffer>)
                : undefined;
        }
        if (body === undefined || !canBeSentAgain(body)) {
          throw new TypeError(
            'fetch failed: the request body is a stream and cannot be sent again after a redirect',
          );
        }
      }

      if (next.origin !== current.origin) {
        for (const name of CREDENTIAL_HEADERS) {
          headers.delete(name);
        }
      }
    } catch (error) {
      discardResponse(response);
      release();
      throw error;
    }
    discardResponse(response);

    const hop: Record<string, unknown> = {
      ...options,
      method,
      headers,
      redirect: 'manual',
    };
    if (body === null || body === undefined) {
      delete hop['body'];
    } else {
      hop['body'] = body;
    }
    if (hop['signal'] === undefined && request !== null) {
      const signal = requestField(request, 'signal');
      if (signal !== undefined && signal !== null) {
        hop['signal'] = signal;
      }
    }

    const refusal = judge(next.href, hop);
    if (refusal !== null) {
      release();
      throw refusal;
    }
    try {
      response = await send(next.href, hop);
    } catch (error) {
      release();
      throw error;
    }
    current = next;
  }
}
