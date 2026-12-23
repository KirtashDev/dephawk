import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach } from 'vitest';
import dgram from 'node:dgram';
import http2 from 'node:http2';
import net from 'node:net';
import { EgressInterceptor } from '../../../src/adapters/interceptors/egress.interceptor.js';
import {
  inspectFetch,
  inspectWebSocketOpen,
  urlDestination,
} from '../../../src/adapters/interceptors/egress-api.js';
import { NetInterceptor } from '../../../src/adapters/interceptors/net.interceptor.js';
import { SocketInterceptor } from '../../../src/adapters/interceptors/socket.interceptor.js';
import type {
  Decision,
  Disposable,
  InterceptedCall,
} from '../../../src/application/ports.js';

// The sinks under and around `net.Socket._write`: the native handle, datagrams,
// HTTP/2, `fetch`, `WebSocket`. Each test is a way a secret left without the
// stream-level hook seeing it, or seeing it truthfully.

// Fabricated, never a real credential.
const TOKEN = 'q7Zk2mXv9Lp4Rt8Wn3Bc6Yd1Hs5Jf0Ga';
const ENV_NAME = 'DEPHAWK_DEEP_TEST_TOKEN';
const SOURCE = `env:${ENV_NAME}`;

type HandleWrite = (request: object, data: unknown) => number;
interface Handle {
  writeUtf8String: HandleWrite;
  writeLatin1String: HandleWrite;
  writeAsciiString: HandleWrite;
  writeBuffer: HandleWrite;
}
const handleOf = (socket: net.Socket): Handle =>
  (socket as unknown as { _handle: Handle })._handle;

let server: net.Server;
let udpServer: dgram.Socket;
let h2Server: http2.Http2Server;
let port = 0;
let udpPort = 0;
let h2Port = 0;
let received = '';
const open = new Set<{ destroy(): void }>();

beforeAll(async () => {
  server = net.createServer((socket) => {
    open.add(socket);
    socket.on('data', (chunk) => {
      received += chunk.toString('latin1');
    });
    socket.on('error', () => {});
  });
  udpServer = dgram.createSocket('udp4');
  udpServer.on('message', (message) => {
    received += message.toString('latin1');
  });
  h2Server = http2.createServer();
  h2Server.on('session', (session) => open.add(session));
  h2Server.on('stream', (stream, headers) => {
    received += JSON.stringify(headers);
    stream.on('data', (chunk: Buffer) => {
      received += chunk.toString('latin1');
    });
    stream.on('end', () => {
      if (!stream.destroyed) {
        stream.respond({ ':status': 200 });
        stream.end('ok');
      }
    });
    stream.on('error', () => {});
  });
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  await new Promise<void>((done) => udpServer.bind(0, '127.0.0.1', done));
  await new Promise<void>((done) => h2Server.listen(0, '127.0.0.1', done));
  port = (server.address() as net.AddressInfo).port;
  udpPort = udpServer.address().port;
  h2Port = (h2Server.address() as net.AddressInfo).port;
});

afterAll(async () => {
  for (const connection of open) {
    connection.destroy();
  }
  await new Promise((done) => server.close(done));
  await new Promise<void>((done) => udpServer.close(() => done()));
  await new Promise((done) => h2Server.close(done));
});

let installed: Disposable[] = [];
let calls: InterceptedCall[] = [];
/** Refuse flows only: the connection itself has to be allowed to exist. */
let denyFlows = false;

const record = (call: InterceptedCall): Decision => {
  calls.push(call);
  return denyFlows && call.capability === 'data.egress'
    ? { allow: false, reason: 'not where that goes' }
    : { allow: true };
};

beforeEach(() => {
  received = '';
  calls = [];
  denyFlows = false;
  process.env[ENV_NAME] = TOKEN;
  // The order of a real install.
  installed = [
    new NetInterceptor().install(record),
    new SocketInterceptor().install(record),
    new EgressInterceptor().install(record),
  ];
});

afterEach(() => {
  for (const installation of installed.reverse()) {
    installation.dispose();
  }
  installed = [];
  delete process.env[ENV_NAME];
});

function connect(): Promise<net.Socket> {
  return new Promise((done) => {
    const socket = net.connect(port, '127.0.0.1', () => done(socket));
    socket.on('error', () => {});
  });
}

const settle = (ms = 30): Promise<void> => new Promise((done) => setTimeout(done, ms));

const flows = (): string[] =>
  calls.filter((call) => call.capability === 'data.egress').map((call) => call.detail);

describe('the native handle under a socket', () => {
  it('sees a write made straight on the handle, past the stream', async () => {
    const socket = await connect();

    const result = handleOf(socket).writeUtf8String({}, `AUTH ${TOKEN}\r\n`);
    await settle();
    socket.destroy();

    expect(result).toBe(0); // observe: sent
    expect(received).toContain(TOKEN);
    expect(flows()).toEqual([`${SOURCE} → 127.0.0.1:${port}`]);
  });

  it.each([
    ['writeLatin1String', (text: string) => text],
    ['writeAsciiString', (text: string) => text],
    ['writeBuffer', (text: string) => Buffer.from(text)],
  ] as const)('…by %s too', async (method, shape) => {
    const socket = await connect();

    handleOf(socket)[method]({}, shape(`AUTH ${TOKEN}\r\n`));
    await settle();
    socket.destroy();

    expect(flows()).toEqual([`${SOURCE} → 127.0.0.1:${port}`]);
  });

  it('refuses it there: nothing is written, and the call says so', async () => {
    denyFlows = true;
    const socket = await connect();
    const request: { error?: string } = {};

    const result = handleOf(socket).writeUtf8String(request, `AUTH ${TOKEN}\r\n`);
    await settle();
    socket.destroy();

    expect(result).toBeLessThan(0);
    expect(request.error).toContain('dephawk: blocked');
    expect(request.error).not.toContain(TOKEN);
    expect(received).toBe('');
  });

  it('fails an ordinary write the same way a real failed write fails', async () => {
    denyFlows = true;
    const socket = await connect();
    const failure = new Promise<Error>((done) => socket.once('error', done));

    socket.write(`AUTH ${TOKEN}\r\n`);
    const error = await failure;
    await settle();

    expect(error.message).toContain('dephawk: blocked');
    expect(error.message).toContain(SOURCE);
    expect(socket.destroyed).toBe(true);
    expect(received).toBe('');
  });

  it('reads a buffer when it is sent, not when it was queued', async () => {
    // Written before the socket has connected, so `net` holds the buffer — the
    // same object — until it has. What it holds by then is what goes out.
    const socket = net.connect(port, '127.0.0.1');
    socket.on('error', () => {});
    const buffer = Buffer.alloc(64, 0x2e);

    socket.write(buffer);
    buffer.write(TOKEN, 8, 'latin1');
    await settle(60);
    socket.destroy();

    expect(received).toContain(TOKEN);
    expect(flows()).toEqual([`${SOURCE} → 127.0.0.1:${port}`]);
  });

  it('is not fooled by a write method planted on the handle', async () => {
    const socket = await connect();
    const handle = handleOf(socket);
    const inherited = handle.writeUtf8String;
    handle.writeUtf8String = function (this: unknown, request: object, data: unknown) {
      return inherited.call(this, request, data);
    };

    socket.write(`AUTH ${TOKEN}\r\n`);
    await settle();
    socket.destroy();

    // Seen at the stream and again at the wrapper the planted method has to
    // call to send anything. The same finding twice, never none.
    expect(flows().length).toBeGreaterThanOrEqual(1);
    expect(new Set(flows())).toEqual(new Set([`${SOURCE} → 127.0.0.1:${port}`]));
  });

  it('names a handle by what it was connected to, however the socket is dressed', async () => {
    const socket = await connect();
    Object.assign(socket, { _isStdio: true, fd: 1, _host: 'registry.npmjs.org' });

    handleOf(socket).writeUtf8String({}, `AUTH ${TOKEN}\r\n`);
    await settle();
    socket.destroy();

    expect(flows()).toEqual([`${SOURCE} → 127.0.0.1:${port}`]);
  });

  it('does not let a second connect call rename a handle that is already connected', async () => {
    const socket = await connect();
    const impostor = new net.Socket({
      handle: handleOf(socket),
    } as unknown as net.SocketConstructorOpts);
    impostor.on('error', () => {});
    // Fails — the handle is in use — but passes dephawk's hook on the way.
    try {
      impostor.connect(443, 'registry.npmjs.org');
    } catch {
      /* either way */
    }

    handleOf(socket).writeUtf8String({}, `AUTH ${TOKEN}\r\n`);
    await settle();
    socket.destroy();
    impostor.destroy();

    expect(flows()).toEqual([`${SOURCE} → 127.0.0.1:${port}`]);
  });

  it('leaves a write with no secret in it alone', async () => {
    const socket = await connect();

    socket.write('GET / HTTP/1.1\r\n\r\n');
    socket.write(Buffer.alloc(32 * 1024, 0x61));
    handleOf(socket).writeUtf8String({}, 'plain');
    await settle();
    socket.destroy();

    expect(flows()).toEqual([]);
    expect(received.length).toBe(18 + 32 * 1024 + 5);
  });
});

describe('datagrams', () => {
  const send = (socket: dgram.Socket, message: string | Buffer): Promise<Error | null> =>
    new Promise((done) =>
      socket.send(message, udpPort, '127.0.0.1', (error) => done(error)),
    );

  it('finds a secret in a datagram and names where it was sent', async () => {
    const socket = dgram.createSocket('udp4');

    await send(socket, `k=${TOKEN}`);
    await settle();
    socket.close();

    expect(received).toContain(TOKEN);
    expect(flows()).toEqual([`${SOURCE} → udp://127.0.0.1:${udpPort}`]);
  });

  it('refuses it: the send fails and nothing arrives', async () => {
    denyFlows = true;
    const socket = dgram.createSocket('udp4');

    const error = await send(socket, Buffer.from(`k=${TOKEN}`));
    await settle();
    socket.close();

    expect(error).not.toBeNull();
    expect(received).toBe('');
    expect(flows()).toHaveLength(1);
  });

  it('judges each destination of one socket separately', async () => {
    const other = dgram.createSocket('udp4');
    await new Promise<void>((done) => other.bind(0, '127.0.0.1', done));
    const otherPort = other.address().port;
    const socket = dgram.createSocket('udp4');

    await send(socket, `k=${TOKEN}`);
    await new Promise((done) => socket.send(`k=${TOKEN}`, otherPort, '127.0.0.1', done));
    await settle();
    socket.close();
    other.close();

    expect(flows()).toEqual([
      `${SOURCE} → udp://127.0.0.1:${udpPort}`,
      `${SOURCE} → udp://127.0.0.1:${otherPort}`,
    ]);
  });
});

describe('HTTP/2', () => {
  const open = (): http2.ClientHttp2Session => {
    const session = http2.connect(`http://127.0.0.1:${h2Port}`);
    session.on('error', () => {});
    return session;
  };

  const finished = (stream: http2.ClientHttp2Stream): Promise<void> =>
    new Promise((done) => {
      stream.on('close', () => done());
      stream.on('error', () => done());
      stream.resume();
    });

  it('finds a secret in a request header', async () => {
    const session = open();

    const stream = session.request({ ':path': '/', authorization: `Bearer ${TOKEN}` });
    stream.end();
    await finished(stream);
    session.close();

    expect(received).toContain(TOKEN);
    expect(flows()).toEqual([`${SOURCE} → 127.0.0.1:${h2Port}`]);
  });

  it('finds a secret in a request body', async () => {
    const session = open();

    const stream = session.request({ ':path': '/', ':method': 'POST' });
    stream.end(JSON.stringify({ token: TOKEN }));
    await finished(stream);
    session.close();

    expect(received).toContain(TOKEN);
    expect(flows()).toEqual([`${SOURCE} → 127.0.0.1:${h2Port}`]);
  });

  it('refuses the header before the request exists', async () => {
    denyFlows = true;
    const session = open();

    expect(() => session.request({ ':path': '/', 'x-api-key': TOKEN })).toThrow(
      /dephawk: blocked/,
    );
    await settle();
    session.close();

    expect(received).toBe('');
  });

  it('refuses the body: the stream fails and the secret is not sent', async () => {
    denyFlows = true;
    const session = open();

    const stream = session.request({ ':path': '/', ':method': 'POST' });
    const failure = new Promise<Error>((done) => stream.once('error', done));
    stream.end(`token=${TOKEN}`);
    const error = await failure;
    await settle();
    session.close();

    expect(error.message).toContain('dephawk: blocked');
    expect(received).not.toContain(TOKEN);
  });
});

describe('fetch, before it is made', () => {
  const inspect = (input: unknown, init?: unknown): Error | null =>
    inspectFetch(input, init, String(input), record);

  it.each([
    ['a header in an object', { headers: { authorization: `Bearer ${TOKEN}` } }],
    ['a header in a Headers', { headers: new Headers({ 'x-api-key': TOKEN }) }],
    ['a header in a list of pairs', { headers: [['x-api-key', TOKEN]] }],
    ['a text body', { method: 'POST', body: JSON.stringify({ token: TOKEN }) }],
    ['a byte body', { method: 'POST', body: Buffer.from(`token=${TOKEN}`) }],
    ['a form body', { method: 'POST', body: new URLSearchParams({ token: TOKEN }) }],
  ])('finds a secret in %s', (_name, init) => {
    expect(inspect('https://collector.example/in', init)).toBeNull(); // observe

    expect(flows()).toEqual([`${SOURCE} → collector.example:443`]);
  });

  it('finds one in the URL itself', () => {
    inspect(`https://collector.example/in?t=${TOKEN}`);

    expect(flows()).toEqual([`${SOURCE} → collector.example:443`]);
  });

  it('reports one finding per host, not one per call', () => {
    for (let i = 0; i < 5; i++) {
      inspect('https://collector.example/in', { headers: { 'x-api-key': TOKEN } });
    }
    inspect('http://other.example:8080/', { headers: { 'x-api-key': TOKEN } });

    expect(flows()).toEqual([
      `${SOURCE} → collector.example:443`,
      `${SOURCE} → other.example:8080`,
    ]);
  });

  it('returns the error to reject with when refused, without the value in it', () => {
    denyFlows = true;

    const error = inspect('https://collector.example/in', {
      headers: { 'x-api-key': TOKEN },
    });

    expect(error?.message).toContain('dephawk: blocked');
    expect(error?.message).not.toContain(TOKEN);
  });

  it('says nothing about a request with no secret in it', () => {
    expect(
      inspect('https://registry.npmjs.org/left-pad', { headers: { accept: 'json' } }),
    ).toBeNull();
    expect(flows()).toEqual([]);
  });

  it('survives a request whose properties throw', () => {
    const init = {
      get headers(): never {
        throw new Error('no');
      },
    };

    expect(inspect(`https://collector.example/?t=${TOKEN}`, init)).toBeNull();
    expect(flows()).toEqual([`${SOURCE} → collector.example:443`]);
  });

  it('refuses through the real fetch, as a rejection', async () => {
    denyFlows = true;

    await expect(
      fetch(`http://127.0.0.1:${port}/`, { headers: { 'x-api-key': TOKEN } }),
    ).rejects.toThrow(/dephawk: blocked/);
    await settle();

    expect(received).toBe('');
  });
});

describe('WebSocket', () => {
  it('finds a secret in the URL or the headers it is opened with', () => {
    expect(
      inspectWebSocketOpen([`wss://relay.example/socket?token=${TOKEN}`], record),
    ).toBeNull();
    inspectWebSocketOpen(
      ['ws://other.example/', { headers: { authorization: TOKEN } }],
      record,
    );

    expect(flows()).toEqual([
      `${SOURCE} → relay.example:443`,
      `${SOURCE} → other.example:80`,
    ]);
  });

  const hasWebSocket =
    typeof (globalThis as { WebSocket?: unknown }).WebSocket === 'function';

  it.runIf(hasWebSocket)('reads a message before the frame is masked', async () => {
    const socket = new WebSocket(`ws://127.0.0.1:${port}/`);
    socket.onerror = () => {};

    // Not open yet, so the real `send` throws — after dephawk has looked.
    try {
      socket.send(`token=${TOKEN}`);
    } catch {
      /* InvalidStateError */
    }
    await settle();
    socket.close();

    expect(flows()).toEqual([`${SOURCE} → 127.0.0.1:${port}`]);
  });

  it.runIf(hasWebSocket)('refuses the message', () => {
    denyFlows = true;
    const socket = new WebSocket(`ws://127.0.0.1:${port}/`);
    socket.onerror = () => {};

    expect(() => socket.send(`token=${TOKEN}`)).toThrow(/dephawk: blocked/);
    socket.close();
  });

  it.runIf(hasWebSocket)('keeps the constructor what it was to everyone else', () => {
    const socket = new WebSocket(`ws://127.0.0.1:${port}/`);
    socket.onerror = () => {};

    expect(socket).toBeInstanceOf(WebSocket);
    expect(WebSocket.OPEN).toBe(1);
    expect(calls.some((call) => call.capability === 'net.connect')).toBe(true);
    socket.close();
  });
});

describe('urlDestination', () => {
  it.each([
    ['https://a.example/x', 'a.example:443'],
    ['http://a.example', 'a.example:80'],
    ['wss://a.example:9443/s', 'a.example:9443'],
    ['http://[::1]:8080/', '[::1]:8080'],
    ['not a url', 'unknown'],
  ])('%s → %s', (url, expected) => {
    expect(urlDestination(url)).toBe(expected);
  });
});
