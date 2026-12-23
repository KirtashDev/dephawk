import { lookup } from 'node:dns/promises';
import {
  createServer,
  request as httpRequest,
  type IncomingMessage,
  type OutgoingHttpHeaders,
  type Server,
  type ServerResponse,
} from 'node:http';
import { connect, type Socket } from 'node:net';
import type { Duplex } from 'node:stream';
import {
  bypassesUpstream,
  formatAuthority,
  isIpLiteral,
  judgeAddresses,
  judgeHost,
  parseAuthority,
  TUNNEL_HEADER,
  type Authority,
  type EgressRules,
  type Upstream,
} from '../../domain/egress.js';

/**
 * The one door out of a sandboxed run.
 *
 * It listens on loopback (or a unix socket, on Linux, where the sandbox has a
 * network of its own) in dephawk's process, *outside* the sandbox, and
 * connects onward only to hosts the rules allow. It speaks what programs
 * already speak to a proxy:
 *
 * - `CONNECT host:port` — HTTPS, and any other TCP protocol, as a tunnel;
 * - `GET http://host/path` — plain HTTP, forwarded;
 * - the same `CONNECT`, marked with {@link TUNNEL_HEADER}, from dephawk itself
 *   inside a JavaScript runtime: answered by the connection, not by a status
 *   line, because the caller behind it is not an HTTP client.
 *
 * What it decides on is the host *name* it is asked for, and what it connects
 * to is the address it resolved and checked — never a second resolution. What
 * it cannot see is what travels inside a TLS tunnel: a tunnel to a granted
 * host is a tunnel to that host's address, whatever is said inside it.
 */

export type Resolve = (host: string) => Promise<string[]>;

export interface EgressAttempt {
  readonly host: string;
  readonly port: number;
  readonly allowed: boolean;
  /** Why it was refused, or why it could not be reached. */
  readonly reason?: string;
  readonly count: number;
}

export interface EgressProxyOptions {
  readonly rules: EgressRules;
  /** A loopback port (0 picks one), or the path of a unix socket. */
  readonly listen: { readonly port: number } | { readonly path: string };
  /** How a host name becomes addresses. Defaults to the system resolver. */
  readonly resolve?: Resolve;
  /** The proxy this machine reaches the internet through, if it needs one. */
  readonly upstream?: Upstream;
  readonly connectTimeoutMs?: number;
}

export interface EgressProxy {
  /** `127.0.0.1:<port>`, or the socket path. */
  readonly endpoint: string;
  /** Every destination asked for, once each, with how often. */
  attempts(): EgressAttempt[];
  close(): Promise<void>;
}

type Decision =
  | { readonly ok: true; readonly addresses: readonly string[] | null }
  | { readonly ok: false; readonly status: number; readonly reason: string };

const HOP_BY_HOP: ReadonlySet<string> = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

const STATUS_TEXT: Readonly<Record<number, string>> = {
  400: 'Bad Request',
  403: 'Forbidden',
  502: 'Bad Gateway',
};

async function systemResolve(host: string): Promise<string[]> {
  const found = await lookup(host, { all: true });
  return found.map((entry) => entry.address);
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export async function startEgressProxy(
  options: EgressProxyOptions,
): Promise<EgressProxy> {
  const { rules } = options;
  const resolve = options.resolve ?? systemResolve;
  const upstream: Upstream = options.upstream ?? { kind: 'none' };
  const timeout = options.connectTimeoutMs ?? 30_000;

  const seen = new Map<string, EgressAttempt>();
  const open = new Set<Duplex>();

  const note = (target: Authority, allowed: boolean, reason?: string): void => {
    const key = `${allowed ? '+' : '-'}${formatAuthority(target.host, target.port)}`;
    const before = seen.get(key);
    seen.set(key, {
      host: target.host,
      port: target.port,
      allowed,
      ...(reason === undefined ? {} : { reason }),
      count: (before?.count ?? 0) + 1,
    });
  };

  const track = <T extends Duplex>(socket: T): T => {
    open.add(socket);
    socket.once('close', () => open.delete(socket));
    return socket;
  };

  const throughUpstream = (host: string): boolean =>
    upstream.kind === 'http' && !bypassesUpstream(host, upstream.bypass);

  const decide = async (target: Authority): Promise<Decision> => {
    const verdict = judgeHost(target.host, rules);
    if (!verdict.allowed) {
      return { ok: false, status: 403, reason: verdict.reason };
    }
    if (verdict.pin !== undefined) {
      return { ok: true, addresses: [verdict.pin] };
    }
    if (throughUpstream(target.host)) {
      // The user's proxy resolves the name; there is no address here to check.
      return { ok: true, addresses: null };
    }
    let addresses: string[];
    if (isIpLiteral(target.host)) {
      addresses = [target.host];
    } else {
      try {
        addresses = await resolve(target.host);
      } catch (error) {
        return {
          ok: false,
          status: 502,
          reason: `${target.host} did not resolve (${message(error)})`,
        };
      }
    }
    const reachable = judgeAddresses(target.host, addresses, rules);
    return reachable.allowed
      ? { ok: true, addresses }
      : { ok: false, status: 403, reason: reachable.reason };
  };

  /** One TCP connection, to one address. */
  const dialAddress = (address: string, port: number): Promise<Socket> =>
    new Promise((done, fail) => {
      const socket = connect({ host: address, port });
      const failed = (error: Error): void => {
        socket.destroy();
        fail(error);
      };
      socket.setTimeout(timeout, () => failed(new Error('timed out')));
      socket.once('error', failed);
      socket.once('connect', () => {
        socket.setTimeout(0);
        socket.off('error', failed);
        done(socket);
      });
    });

  /** A tunnel to `target`, asked of the user's own proxy. */
  const dialUpstream = (target: Authority): Promise<Socket> =>
    new Promise((done, fail) => {
      if (upstream.kind !== 'http') {
        fail(new Error('no upstream proxy'));
        return;
      }
      const socket = connect({ host: upstream.host, port: upstream.port });
      const authority = formatAuthority(target.host, target.port);
      let buffered = Buffer.alloc(0);
      const failed = (error: Error): void => {
        socket.destroy();
        fail(error);
      };
      const onData = (chunk: Buffer): void => {
        buffered = Buffer.concat([buffered, chunk]);
        const end = buffered.indexOf('\r\n\r\n');
        if (end === -1) {
          if (buffered.length > 16_384) {
            failed(new Error('the upstream proxy sent no readable answer'));
          }
          return;
        }
        socket.off('data', onData);
        socket.pause();
        const status = /^HTTP\/1\.[01] (\d{3})/.exec(buffered.toString('latin1', 0, end));
        if (status?.[1] !== '200') {
          failed(new Error(`the upstream proxy answered ${status?.[1] ?? 'unreadably'}`));
          return;
        }
        const rest = buffered.subarray(end + 4);
        if (rest.length > 0) {
          socket.unshift(rest);
        }
        socket.setTimeout(0);
        socket.off('error', failed);
        done(socket);
      };
      socket.setTimeout(timeout, () => failed(new Error('timed out')));
      socket.once('error', failed);
      socket.on('data', onData);
      socket.once('connect', () => {
        const authorization =
          upstream.credentials === null
            ? ''
            : `Proxy-Authorization: Basic ${Buffer.from(upstream.credentials).toString('base64')}\r\n`;
        socket.write(
          `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n${authorization}\r\n`,
        );
      });
    });

  const dial = async (
    target: Authority,
    addresses: readonly string[] | null,
  ): Promise<Socket> => {
    if (addresses === null) {
      return dialUpstream(target);
    }
    let last: unknown = new Error('no address');
    for (const address of addresses) {
      try {
        return await dialAddress(address, target.port);
      } catch (error) {
        last = error;
      }
    }
    throw last;
  };

  /** Say no to an HTTP client; to a tunnelled caller, the closed door says it. */
  const turnAway = (
    client: Duplex,
    quiet: boolean,
    status: number,
    why: string,
  ): void => {
    if (quiet || client.destroyed) {
      client.destroy();
      return;
    }
    const body = `dephawk sandbox: ${why}\n`;
    client.end(
      `HTTP/1.1 ${String(status)} ${STATUS_TEXT[status] ?? 'Error'}\r\n` +
        'Content-Type: text/plain; charset=utf-8\r\n' +
        `Content-Length: ${String(Buffer.byteLength(body))}\r\n` +
        'Connection: close\r\n\r\n' +
        body,
    );
  };

  const join = (client: Duplex, remote: Socket): void => {
    track(remote);
    const drop = (): void => {
      client.destroy();
      remote.destroy();
    };
    client.on('error', drop);
    remote.on('error', drop);
    client.on('close', () => remote.destroy());
    remote.on('close', () => client.destroy());
    remote.pipe(client);
    client.pipe(remote);
  };

  const onConnect = async (
    request: IncomingMessage,
    client: Duplex,
    head: Buffer,
  ): Promise<void> => {
    client.pause();
    client.on('error', () => client.destroy());
    const quiet = request.headers[TUNNEL_HEADER] !== undefined;
    const target = parseAuthority(request.url ?? '');
    if (target === null) {
      turnAway(client, quiet, 400, 'CONNECT needs a host:port');
      return;
    }
    const decision = await decide(target);
    if (!decision.ok) {
      note(target, false, decision.reason);
      turnAway(client, quiet, decision.status, decision.reason);
      return;
    }
    let remote: Socket;
    try {
      remote = await dial(target, decision.addresses);
    } catch (error) {
      const why = `${formatAuthority(target.host, target.port)} could not be reached (${message(error)})`;
      note(target, true, why);
      turnAway(client, quiet, 502, why);
      return;
    }
    note(target, true);
    if (client.destroyed) {
      remote.destroy();
      return;
    }
    if (!quiet) {
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    }
    if (head.length > 0) {
      remote.write(head);
    }
    join(client, remote);
  };

  /** Plain HTTP, asked for in absolute form: `GET http://host/path`. */
  const httpTarget = (
    request: IncomingMessage,
  ): { url: URL; target: Authority } | null => {
    let url: URL;
    try {
      url = new URL(request.url ?? '');
    } catch {
      return null;
    }
    if (url.protocol !== 'http:' && url.protocol !== 'ws:') {
      return null;
    }
    const target = parseAuthority(url.host, 80);
    return target === null ? null : { url, target };
  };

  const forwardedHeaders = (
    request: IncomingMessage,
    host: string,
  ): OutgoingHttpHeaders => {
    const headers: Record<string, string | string[]> = {};
    for (let i = 0; i + 1 < request.rawHeaders.length; i += 2) {
      const name = request.rawHeaders[i] as string;
      const value = request.rawHeaders[i + 1] as string;
      const lower = name.toLowerCase();
      if (HOP_BY_HOP.has(lower) || lower === 'host') {
        continue;
      }
      const existing = headers[name];
      headers[name] =
        existing === undefined
          ? value
          : Array.isArray(existing)
            ? [...existing, value]
            : [existing, value];
    }
    headers['Host'] = host;
    return headers;
  };

  const onRequest = async (
    request: IncomingMessage,
    response: ServerResponse,
  ): Promise<void> => {
    const refuse = (status: number, why: string): void => {
      response.writeHead(status, {
        'Content-Type': 'text/plain; charset=utf-8',
        Connection: 'close',
      });
      response.end(`dephawk sandbox: ${why}\n`);
    };
    const asked = httpTarget(request);
    if (asked === null) {
      refuse(
        400,
        'this is a proxy: ask for http://host/path, or CONNECT host:port for anything else',
      );
      return;
    }
    const { url, target } = asked;
    const decision = await decide(target);
    if (!decision.ok) {
      note(target, false, decision.reason);
      refuse(decision.status, decision.reason);
      return;
    }
    note(target, true);
    const headers = forwardedHeaders(request, url.host);
    const viaUpstream = decision.addresses === null && upstream.kind === 'http';
    if (viaUpstream && upstream.credentials !== null) {
      headers['Proxy-Authorization'] =
        `Basic ${Buffer.from(upstream.credentials).toString('base64')}`;
    }
    const outgoing = httpRequest({
      host: viaUpstream ? upstream.host : (decision.addresses?.[0] ?? target.host),
      port: viaUpstream ? upstream.port : target.port,
      method: request.method ?? 'GET',
      path: viaUpstream ? url.href : `${url.pathname}${url.search}`,
      headers,
      agent: false,
      setHost: false,
      timeout,
    });
    outgoing.on('timeout', () => outgoing.destroy(new Error('timed out')));
    outgoing.on('error', (error) => {
      if (response.headersSent) {
        response.destroy();
        return;
      }
      refuse(502, `${url.host} could not be reached (${message(error)})`);
    });
    outgoing.on('response', (answer) => {
      const passed: string[] = [];
      for (let i = 0; i + 1 < answer.rawHeaders.length; i += 2) {
        const name = answer.rawHeaders[i] as string;
        if (!HOP_BY_HOP.has(name.toLowerCase())) {
          passed.push(name, answer.rawHeaders[i + 1] as string);
        }
      }
      response.writeHead(answer.statusCode ?? 502, answer.statusMessage, passed);
      answer.pipe(response);
    });
    request.pipe(outgoing);
  };

  /** `ws://` through a proxy arrives as a plain request that asks to upgrade. */
  const onUpgrade = async (
    request: IncomingMessage,
    client: Duplex,
    head: Buffer,
  ): Promise<void> => {
    client.pause();
    client.on('error', () => client.destroy());
    const asked = httpTarget(request);
    if (asked === null) {
      turnAway(client, false, 400, 'an upgrade through this proxy needs an absolute URL');
      return;
    }
    const { url, target } = asked;
    const decision = await decide(target);
    if (!decision.ok) {
      note(target, false, decision.reason);
      turnAway(client, false, decision.status, decision.reason);
      return;
    }
    let remote: Socket;
    try {
      remote = await dial(target, decision.addresses);
    } catch (error) {
      const why = `${url.host} could not be reached (${message(error)})`;
      note(target, true, why);
      turnAway(client, false, 502, why);
      return;
    }
    note(target, true);
    const lines = [`${request.method ?? 'GET'} ${url.pathname}${url.search} HTTP/1.1`];
    for (let i = 0; i + 1 < request.rawHeaders.length; i += 2) {
      const name = request.rawHeaders[i] as string;
      if (!name.toLowerCase().startsWith('proxy-')) {
        lines.push(`${name}: ${request.rawHeaders[i + 1] as string}`);
      }
    }
    remote.write(`${lines.join('\r\n')}\r\n\r\n`);
    if (head.length > 0) {
      remote.write(head);
    }
    join(client, remote);
  };

  const server: Server = createServer();
  // Listening is not a reason to stay alive: the run it serves is.
  server.unref();
  server.on('connection', (socket) => track(socket));
  server.on('connect', (request, client, head) => {
    void onConnect(request, client, head).catch(() => client.destroy());
  });
  server.on('upgrade', (request, client, head) => {
    void onUpgrade(request, client, head).catch(() => client.destroy());
  });
  server.on('request', (request, response) => {
    void onRequest(request, response).catch(() => response.destroy());
  });
  server.on('clientError', (_error, socket) => socket.destroy());

  const endpoint = await new Promise<string>((done, fail) => {
    server.once('error', fail);
    const listening = (): void => {
      server.off('error', fail);
      const address = server.address();
      done(
        typeof address === 'object' && address !== null
          ? `127.0.0.1:${String(address.port)}`
          : String(address),
      );
    };
    if ('path' in options.listen) {
      server.listen(options.listen.path, listening);
    } else {
      server.listen(options.listen.port, '127.0.0.1', listening);
    }
  });

  return {
    endpoint,
    attempts: () => [...seen.values()],
    close: () =>
      new Promise((done) => {
        for (const socket of open) {
          socket.destroy();
        }
        server.close(() => done());
        server.closeAllConnections();
      }),
  };
}
