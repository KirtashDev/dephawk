import { afterEach, beforeAll, afterAll, describe, expect, it } from 'vitest';
import http from 'node:http';
import net from 'node:net';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  startEgressProxy,
  type EgressProxy,
  type EgressProxyOptions,
} from '../../../src/adapters/sandbox/egress-proxy.js';
import { tunnelRequest, type EgressRules } from '../../../src/domain/egress.js';

// Everything here is on loopback. The names are `.test` names, which resolve
// nowhere: a test resolver says where they are, and the proxy is told which of
// them may be found inside the network.

let origin: http.Server;
let originPort = 0;
let echo: net.Server;
let echoPort = 0;
const proxies: EgressProxy[] = [];

beforeAll(async () => {
  origin = http.createServer((request, response) => {
    let body = '';
    request.on('data', (chunk: Buffer) => (body += chunk.toString()));
    request.on('end', () => {
      response.setHeader('X-Seen-Host', request.headers.host ?? '');
      response.setHeader(
        'X-Seen-Proxy-Header',
        request.headers['proxy-authorization'] ?? 'none',
      );
      response.end(`${request.method ?? ''} ${request.url ?? ''} ${body}`);
    });
  });
  origin.on('upgrade', (request, socket) => {
    socket.end(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Path: ${request.url ?? ''}\r\n\r\n`,
    );
  });
  echo = net.createServer((socket) => {
    socket.on('error', () => undefined);
    socket.on('data', (chunk) => socket.write(`echo:${chunk.toString()}`));
  });
  await new Promise<void>((done) => origin.listen(0, '127.0.0.1', done));
  await new Promise<void>((done) => echo.listen(0, '127.0.0.1', done));
  originPort = (origin.address() as net.AddressInfo).port;
  echoPort = (echo.address() as net.AddressInfo).port;
});

afterAll(() => {
  origin.close();
  echo.close();
});

afterEach(async () => {
  await Promise.all(proxies.splice(0).map((proxy) => proxy.close()));
});

const resolve = (host: string): Promise<string[]> =>
  host.endsWith('.test')
    ? Promise.resolve(['127.0.0.1'])
    : Promise.reject(new Error('ENOTFOUND'));

async function start(
  rules: Partial<EgressRules>,
  more: Partial<EgressProxyOptions> = {},
): Promise<EgressProxy & { port: number }> {
  const proxy = await startEgressProxy({
    rules: { hosts: rules.hosts ?? [], pins: rules.pins ?? {} },
    listen: { port: 0 },
    resolve,
    connectTimeoutMs: 2000,
    ...more,
  });
  proxies.push(proxy);
  return Object.assign(proxy, { port: Number(proxy.endpoint.split(':')[1]) });
}

/** One raw exchange: send `text`, collect everything until the other side closes. */
function exchange(port: number, text: string, more?: string): Promise<string> {
  return new Promise((done) => {
    const socket = net.connect(port, '127.0.0.1');
    let seen = '';
    socket.on('data', (chunk) => {
      seen += chunk.toString();
      if (
        more !== undefined &&
        seen.includes('200 Connection Established') &&
        !seen.includes('echo:')
      ) {
        socket.write(more);
      }
      if (seen.includes('echo:')) {
        socket.end();
      }
    });
    socket.on('error', () => done(`${seen}<error>`));
    socket.on('close', () => done(seen));
    socket.write(text);
  });
}

function viaProxy(
  port: number,
  url: string,
  options: http.RequestOptions = {},
  body?: string,
): Promise<{ status: number; body: string; headers: http.IncomingHttpHeaders }> {
  return new Promise((done, fail) => {
    const request = http.request(
      {
        host: '127.0.0.1',
        port,
        path: url,
        headers: { Host: new URL(url).host },
        ...options,
      },
      (response) => {
        let text = '';
        response.on('data', (chunk: Buffer) => (text += chunk.toString()));
        response.on('end', () =>
          done({
            status: response.statusCode ?? 0,
            body: text,
            headers: response.headers,
          }),
        );
      },
    );
    request.on('error', fail);
    request.end(body);
  });
}

// The pin is what lets a `.test` name be found on loopback: a granted name that
// merely *resolves* there is refused (see below).
const pinned = { 'fixture.test': '127.0.0.1' };

describe('egress proxy: CONNECT', () => {
  it('tunnels to a host that is allowed', async () => {
    const proxy = await start({ pins: pinned });

    const seen = await exchange(
      proxy.port,
      `CONNECT fixture.test:${String(echoPort)} HTTP/1.1\r\nHost: fixture.test\r\n\r\n`,
      'hello',
    );

    expect(seen).toContain('HTTP/1.1 200 Connection Established');
    expect(seen).toContain('echo:hello');
    expect(proxy.attempts()).toEqual([
      { host: 'fixture.test', port: echoPort, allowed: true, count: 1 },
    ]);
  });

  it('refuses a host that is not, by name, with 403', async () => {
    const proxy = await start({ pins: pinned });

    const seen = await exchange(
      proxy.port,
      `CONNECT evil.test:${String(echoPort)} HTTP/1.1\r\nHost: evil.test\r\n\r\n`,
    );

    expect(seen).toMatch(/^HTTP\/1\.1 403 Forbidden/);
    expect(seen).toContain(
      'dephawk sandbox: evil.test is not among the hosts this run may reach',
    );
    expect(seen).not.toContain('echo:');
    expect(proxy.attempts()).toEqual([
      {
        host: 'evil.test',
        port: echoPort,
        allowed: false,
        reason: 'evil.test is not among the hosts this run may reach',
        count: 1,
      },
    ]);
  });

  it('counts a destination asked for again, once', async () => {
    const proxy = await start({});
    const ask = `CONNECT evil.test:443 HTTP/1.1\r\n\r\n`;

    await exchange(proxy.port, ask);
    await exchange(proxy.port, ask);

    expect(proxy.attempts()).toHaveLength(1);
    expect(proxy.attempts()[0]?.count).toBe(2);
  });

  it('refuses what is not a host:port', async () => {
    const proxy = await start({ pins: pinned });

    for (const target of ['fixture.test', 'fixture.test:0', 'fixture.test:80/x']) {
      const seen = await exchange(proxy.port, `CONNECT ${target} HTTP/1.1\r\n\r\n`);
      expect(seen).toMatch(/^HTTP\/1\.1 400/);
    }
    // Not a request line at all: nothing is said, and nothing is connected.
    expect(await exchange(proxy.port, 'CONNECT a b:80 HTTP/1.1\r\n\r\n')).not.toContain(
      '200',
    );
    expect(proxy.attempts()).toEqual([]);
  });

  it('says so when an allowed host cannot be reached', async () => {
    const proxy = await start({ pins: pinned });
    const closed = await new Promise<number>((done) => {
      const server = net.createServer().listen(0, '127.0.0.1', () => {
        const { port } = server.address() as net.AddressInfo;
        server.close(() => done(port));
      });
    });

    const seen = await exchange(
      proxy.port,
      `CONNECT fixture.test:${String(closed)} HTTP/1.1\r\n\r\n`,
    );

    expect(seen).toMatch(/^HTTP\/1\.1 502 Bad Gateway/);
    expect(seen).toContain('could not be reached');
  });
});

describe('egress proxy: the address a name resolves to', () => {
  it('refuses a granted name that resolves inside the network', async () => {
    // `rebind.test` is granted, and the resolver says it is on loopback: the
    // way a public name is turned on the machine the proxy runs on.
    const proxy = await start({ hosts: ['rebind.test'] });

    const seen = await exchange(
      proxy.port,
      `CONNECT rebind.test:${String(echoPort)} HTTP/1.1\r\n\r\n`,
      'hello',
    );

    expect(seen).toMatch(/^HTTP\/1\.1 403/);
    expect(seen).toContain('rebind.test resolves to 127.0.0.1, inside the network');
    expect(seen).not.toContain('echo:');
  });

  it('refuses the metadata address and loopback asked for outright', async () => {
    const proxy = await start({ hosts: ['fixture.test'] });

    for (const inside of [
      '169.254.169.254:80',
      `127.0.0.1:${String(echoPort)}`,
      `localhost:${String(echoPort)}`,
    ]) {
      const seen = await exchange(proxy.port, `CONNECT ${inside} HTTP/1.1\r\n\r\n`);
      expect(seen).toMatch(/^HTTP\/1\.1 403/);
    }
  });

  it('reaches an inside address that is itself listed', async () => {
    const proxy = await start({ hosts: ['127.0.0.1'] });

    const seen = await exchange(
      proxy.port,
      `CONNECT 127.0.0.1:${String(echoPort)} HTTP/1.1\r\n\r\n`,
      'hello',
    );

    expect(seen).toContain('echo:hello');
  });

  it('a name that does not resolve is a 502, not a way through', async () => {
    const proxy = await start({ hosts: ['nowhere.invalid'] });

    const seen = await exchange(
      proxy.port,
      'CONNECT nowhere.invalid:443 HTTP/1.1\r\n\r\n',
    );

    expect(seen).toMatch(/^HTTP\/1\.1 502/);
    expect(seen).toContain('did not resolve');
  });
});

describe('egress proxy: a tunnel dephawk asked for in-process', () => {
  it('is answered by the connection itself, with no status line', async () => {
    const proxy = await start({ pins: pinned });

    const seen = await exchange(
      proxy.port,
      `${tunnelRequest('fixture.test', echoPort)}hello`,
    );

    expect(seen).toBe('echo:hello');
  });

  it('carries what was written before the tunnel was up, in order', async () => {
    const proxy = await start({ pins: pinned });

    const seen = await new Promise<string>((done) => {
      const socket = net.connect(proxy.port, '127.0.0.1');
      let text = '';
      socket.on('data', (chunk) => {
        text += chunk.toString();
        if (text.includes('two')) {
          socket.end();
        }
      });
      socket.on('close', () => done(text));
      socket.write(tunnelRequest('fixture.test', echoPort));
      socket.write('one ');
      setTimeout(() => socket.write('two'), 20);
    });

    expect(seen.replace(/echo:/g, '')).toBe('one two');
  });

  it('is refused by closing it, and written down', async () => {
    const proxy = await start({ pins: pinned });

    const seen = await exchange(
      proxy.port,
      `${tunnelRequest('evil.test', echoPort)}hello`,
    );

    expect(seen.replace('<error>', '')).toBe('');
    expect(proxy.attempts()[0]).toMatchObject({ host: 'evil.test', allowed: false });
  });
});

describe('egress proxy: plain HTTP', () => {
  it('forwards a request for an allowed host, and not the proxy headers', async () => {
    const proxy = await start({ pins: pinned });
    const url = `http://fixture.test:${String(originPort)}/path?q=1`;

    const answer = await viaProxy(
      proxy.port,
      url,
      {
        method: 'POST',
        headers: { Host: 'ignored', 'Proxy-Authorization': 'Basic CANARY' },
      },
      'payload',
    );

    expect(answer.status).toBe(200);
    expect(answer.body).toBe('POST /path?q=1 payload');
    expect(answer.headers['x-seen-host']).toBe(`fixture.test:${String(originPort)}`);
    expect(answer.headers['x-seen-proxy-header']).toBe('none');
  });

  it('refuses a request for any other host', async () => {
    const proxy = await start({ pins: pinned });

    const answer = await viaProxy(proxy.port, `http://evil.test:${String(originPort)}/`);

    expect(answer.status).toBe(403);
    expect(answer.body).toContain('evil.test is not among the hosts this run may reach');
  });

  it('judges every request on a connection, not only the first', async () => {
    const proxy = await start({ pins: pinned });
    const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });

    const first = await viaProxy(
      proxy.port,
      `http://fixture.test:${String(originPort)}/a`,
      { agent },
    );
    const second = await viaProxy(
      proxy.port,
      `http://evil.test:${String(originPort)}/b`,
      { agent },
    );
    agent.destroy();

    expect(first.status).toBe(200);
    expect(second.status).toBe(403);
  });

  it('is not a web server: a request for a path is told what this is', async () => {
    const proxy = await start({ pins: pinned });

    const answer = await viaProxy(proxy.port, 'http://x.test/', { path: '/etc/passwd' });

    expect(answer.status).toBe(400);
    expect(answer.body).toContain('this is a proxy');
  });

  it('carries an upgrade to an allowed host, and refuses one to another', async () => {
    const proxy = await start({ pins: pinned });
    const ask = (host: string): string =>
      `GET http://${host}:${String(originPort)}/socket HTTP/1.1\r\nHost: ${host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n`;

    expect(await exchange(proxy.port, ask('fixture.test'))).toContain('X-Path: /socket');
    expect(await exchange(proxy.port, ask('evil.test'))).toMatch(/^HTTP\/1\.1 403/);
  });

  it('does not answer something that is not HTTP', async () => {
    const proxy = await start({ pins: pinned });

    const seen = await exchange(proxy.port, '\u0016\u0003\u0001\u0002\u0000\u0001\u0000');

    expect(seen).not.toContain('echo:');
    expect(proxy.attempts()).toEqual([]);
  });
});

describe('egress proxy: through the proxy the machine itself needs', () => {
  it('asks that proxy for the tunnel, with its credentials', async () => {
    const asked: string[] = [];
    const corporate = http.createServer();
    corporate.on('connect', (request, client: net.Socket) => {
      asked.push(`${request.url ?? ''} ${request.headers['proxy-authorization'] ?? ''}`);
      const remote = net.connect(echoPort, '127.0.0.1', () => {
        client.write('HTTP/1.1 200 OK\r\n\r\n');
        remote.pipe(client);
        client.pipe(remote);
      });
      remote.on('error', () => client.destroy());
      client.on('error', () => remote.destroy());
    });
    await new Promise<void>((done) => corporate.listen(0, '127.0.0.1', done));
    const { port } = corporate.address() as net.AddressInfo;
    try {
      const proxy = await start(
        { hosts: ['outside.example'] },
        {
          upstream: {
            kind: 'http',
            host: '127.0.0.1',
            port,
            credentials: 'user:CANARY-inert',
            bypass: [],
          },
        },
      );

      const allowed = await exchange(
        proxy.port,
        'CONNECT outside.example:443 HTTP/1.1\r\n\r\n',
        'hello',
      );
      const refused = await exchange(
        proxy.port,
        'CONNECT evil.example:443 HTTP/1.1\r\n\r\n',
      );

      expect(allowed).toContain('echo:hello');
      expect(refused).toMatch(/^HTTP\/1\.1 403/);
      // Only the allowed host was ever mentioned to the proxy upstream.
      expect(asked).toEqual([
        `outside.example:443 Basic ${Buffer.from('user:CANARY-inert').toString('base64')}`,
      ]);
    } finally {
      corporate.closeAllConnections();
      corporate.close();
    }
  });

  it('a refusal from that proxy is a 502 here', async () => {
    const corporate = http.createServer();
    corporate.on('connect', (_request, client: net.Socket) => {
      client.end('HTTP/1.1 407 Proxy Authentication Required\r\n\r\n');
    });
    await new Promise<void>((done) => corporate.listen(0, '127.0.0.1', done));
    const { port } = corporate.address() as net.AddressInfo;
    try {
      const proxy = await start(
        { hosts: ['outside.example'] },
        {
          upstream: {
            kind: 'http',
            host: '127.0.0.1',
            port,
            credentials: null,
            bypass: [],
          },
        },
      );

      const seen = await exchange(
        proxy.port,
        'CONNECT outside.example:443 HTTP/1.1\r\n\r\n',
      );

      expect(seen).toMatch(/^HTTP\/1\.1 502/);
      expect(seen).toContain('the upstream proxy answered 407');
    } finally {
      corporate.closeAllConnections();
      corporate.close();
    }
  });
});

describe('egress proxy: on a unix socket', () => {
  it('serves the same there, for a sandbox with a network of its own', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'dephawk-egress-test-'));
    try {
      const proxy = await startEgressProxy({
        rules: { hosts: [], pins: pinned },
        listen: { path: join(directory, 'proxy.sock') },
        resolve,
      });
      proxies.push(proxy);
      expect(proxy.endpoint).toBe(join(directory, 'proxy.sock'));

      const seen = await new Promise<string>((done) => {
        const socket = net.connect({ path: proxy.endpoint });
        let text = '';
        socket.on('data', (chunk) => {
          text += chunk.toString();
          socket.end();
        });
        socket.on('close', () => done(text));
        socket.write(`${tunnelRequest('fixture.test', echoPort)}hello`);
      });

      expect(seen).toBe('echo:hello');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
});
