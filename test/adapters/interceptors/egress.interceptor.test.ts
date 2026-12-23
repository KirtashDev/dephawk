import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach } from 'vitest';
import net from 'node:net';
import http from 'node:http';
import stream from 'node:stream';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  EgressInterceptor,
  inspectHostname,
} from '../../../src/adapters/interceptors/egress.interceptor.js';
import {
  noteEnvSecret,
  noteSecretFile,
  noteSocket,
  trackedWindows,
} from '../../../src/adapters/interceptors/taint.js';
import { SocketInterceptor } from '../../../src/adapters/interceptors/socket.interceptor.js';
import type { Disposable } from '../../../src/application/ports.js';
import { recordSpy } from './spy.js';

// Fabricated, never real credentials.
const TOKEN = 'q7Zk2mXv9Lp4Rt8Wn3Bc6Yd1Hs5Jf0Ga';
const FILE_TOKEN = 'M4tTn8VwQ2xKc6Pz0Rj5Ls9Hd3Gb7Yf1';
const LATE_TOKEN = 'Hd3Gb7Yf1M4tTn8VwQ2xKc6Pz0Rj5Ls9';
const ENV_NAME = 'DEPHAWK_EGRESS_TEST_TOKEN';

let server: net.Server;
let httpServer: http.Server;
let port = 0;
let httpPort = 0;
let received = '';
let workDir = '';

beforeAll(async () => {
  workDir = mkdtempSync(join(tmpdir(), 'dephawk-egress-'));
  server = net.createServer((socket) => {
    socket.on('data', (chunk) => {
      received += chunk.toString('latin1');
    });
    socket.on('error', () => {});
  });
  httpServer = http.createServer((req, res) => {
    req.on('data', (chunk: Buffer) => {
      received += chunk.toString('latin1');
    });
    req.on('end', () => res.end('ok'));
  });
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  await new Promise<void>((done) => httpServer.listen(0, '127.0.0.1', done));
  port = (server.address() as net.AddressInfo).port;
  httpPort = (httpServer.address() as net.AddressInfo).port;
});

afterAll(async () => {
  await new Promise((done) => server.close(done));
  await new Promise((done) => httpServer.close(done));
  rmSync(workDir, { recursive: true, force: true });
});

let installed: Disposable | undefined;
let spy = recordSpy();

beforeEach(() => {
  received = '';
  spy = recordSpy();
  process.env[ENV_NAME] = TOKEN;
  // With the socket interceptor, as in a real install: it is what tells this
  // one where a socket that has not connected yet was pointed.
  const egress = new EgressInterceptor().install(spy.record);
  const sockets = new SocketInterceptor().install(spy.record);
  installed = {
    dispose(): void {
      sockets.dispose();
      egress.dispose();
    },
  };
});

afterEach(() => {
  installed?.dispose();
  installed = undefined;
  delete process.env[ENV_NAME];
});

function connect(): Promise<net.Socket> {
  return new Promise((done) => {
    const socket = net.connect(port, '127.0.0.1', () => done(socket));
    socket.on('error', () => {});
  });
}

const settle = (ms = 25): Promise<void> => new Promise((done) => setTimeout(done, ms));

const flows = (): string[] =>
  spy.calls
    .filter((call) => call.capability === 'data.egress')
    .map((call) => call.detail);

const SOURCE = `env:${ENV_NAME}`;

/** RFC 4648 base32, unpadded — written out so the test does not share the code under test. */
function base32(text: string): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const byte of Buffer.from(text)) {
    bits += byte.toString(2).padStart(8, '0');
  }
  let out = '';
  for (let i = 0; i < bits.length; i += 5) {
    out += alphabet[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)];
  }
  return out;
}

describe('EgressInterceptor — what it sees', () => {
  it('seeds itself from the secrets already in the environment', () => {
    expect(trackedWindows()).toBeGreaterThan(0);
  });

  it('records a secret written to a socket, with where it went', async () => {
    const socket = await connect();
    socket.write(`AUTH ${TOKEN}\r\n`);
    await settle();
    socket.destroy();

    expect(flows()).toEqual([`${SOURCE} → 127.0.0.1:${port}`]);
    expect(received).toContain(TOKEN); // observe: nothing was stopped
  });

  it('records nothing for a write that carries no secret', async () => {
    const socket = await connect();
    socket.write('GET / HTTP/1.1\r\nHost: example\r\n\r\n');
    socket.write(Buffer.alloc(64 * 1024, 0x61));
    await settle();
    socket.destroy();

    expect(flows()).toEqual([]);
  });

  it('never puts the value in what it records', async () => {
    const socket = await connect();
    socket.write(`AUTH ${TOKEN}\r\n`);
    await settle();
    socket.destroy();

    const recorded = JSON.stringify(spy.calls);
    expect(recorded).not.toContain(TOKEN);
    expect(recorded).not.toContain(TOKEN.slice(0, 12));
  });

  it('records one finding per secret per connection, however many writes carry it', async () => {
    const socket = await connect();
    for (let i = 0; i < 5; i++) {
      socket.write(`AUTH ${TOKEN}\r\n`);
    }
    await settle();
    socket.destroy();

    expect(flows()).toHaveLength(1);

    const second = await connect();
    second.write(`AUTH ${TOKEN}\r\n`);
    await settle();
    second.destroy();

    expect(flows()).toHaveLength(2); // a new connection is a new finding
  });

  it.each([
    ['base64', (token: string) => Buffer.from(`user:${token}`).toString('base64')],
    ['hex', (token: string) => Buffer.from(token).toString('hex')],
    [
      'percent-encoded inside a URL',
      (token: string) => `/?t=${encodeURIComponent(token)}`,
    ],
  ])('sees it %s', async (_name, encode) => {
    const socket = await connect();
    socket.write(`${encode(TOKEN)}\r\n`);
    await settle();
    socket.destroy();

    expect(flows()).toEqual([`${SOURCE} → 127.0.0.1:${port}`]);
  });

  it('sees it as bytes', async () => {
    const socket = await connect();
    socket.write(Buffer.from(`AUTH ${TOKEN}`));
    socket.write(new Uint8Array(Buffer.from('more')));
    await settle();
    socket.destroy();

    expect(flows()).toHaveLength(1);
  });
});

describe('EgressInterceptor — every way onto the wire', () => {
  it('a secret split across writes', async () => {
    const socket = await connect();
    socket.write(`AUTH ${TOKEN.slice(0, 9)}`);
    await settle(5);
    socket.write(TOKEN.slice(9));
    await settle();
    socket.destroy();

    expect(flows()).toHaveLength(1);
  });

  it('a secret written a byte at a time', async () => {
    const socket = await connect();
    for (const char of TOKEN) {
      socket.write(char);
    }
    await settle();
    socket.destroy();

    expect(flows()).toHaveLength(1);
  });

  it('end(data), which never goes through write()', async () => {
    const socket = await connect();
    socket.end(`AUTH ${TOKEN}`);
    await settle();

    expect(flows()).toHaveLength(1);
  });

  it('a write queued before the socket has connected', async () => {
    const socket = net.connect(port, '127.0.0.1');
    socket.on('error', () => {});
    socket.write(`AUTH ${TOKEN}`);
    await settle(40);
    socket.destroy();

    expect(flows()).toHaveLength(1);
  });

  it('corked writes, flushed together', async () => {
    const socket = await connect();
    socket.cork();
    socket.write('AUTH ');
    socket.write(TOKEN);
    socket.uncork();
    await settle();
    socket.destroy();

    expect(flows()).toHaveLength(1);
  });

  it('the stream base class called directly on the socket', async () => {
    const socket = await connect();
    stream.Writable.prototype.write.call(socket, `AUTH ${TOKEN}`, 'utf8', () => {});
    await settle();
    socket.destroy();

    expect(flows()).toHaveLength(1);
  });

  it('an HTTP request body', async () => {
    await new Promise<void>((done) => {
      const request = http.request(
        { host: '127.0.0.1', port: httpPort, method: 'POST', agent: false },
        (response) => {
          response.resume();
          response.on('end', done);
        },
      );
      request.end(JSON.stringify({ token: TOKEN }));
    });

    expect(flows()).toEqual([`${SOURCE} → 127.0.0.1:${httpPort}`]);
  });

  it('an HTTP request header', async () => {
    await new Promise<void>((done) => {
      const request = http.request(
        {
          host: '127.0.0.1',
          port: httpPort,
          agent: false,
          headers: { authorization: `Bearer ${TOKEN}` },
        },
        (response) => {
          response.resume();
          response.on('end', done);
        },
      );
      request.end();
    });

    expect(flows()).toHaveLength(1);
  });
});

describe('EgressInterceptor — where secrets come from', () => {
  it('a credentials file that was read', async () => {
    const path = join(workDir, 'credentials');
    writeFileSync(
      path,
      `[default]\nregistry=https://registry.example/\ntoken=${FILE_TOKEN}\n`,
    );
    noteSecretFile(path);

    const socket = await connect();
    socket.write(`AUTH ${FILE_TOKEN}`);
    await settle();
    socket.destroy();

    expect(flows()).toEqual([`file:${path} → 127.0.0.1:${port}`]);
  });

  it('…but not the parts of it that are not secret', async () => {
    const path = join(workDir, 'npmrc');
    writeFileSync(path, `registry=https://registry.example/\ntoken=${FILE_TOKEN}\n`);
    noteSecretFile(path);

    const socket = await connect();
    socket.write('GET https://registry.example/ HTTP/1.1\r\n\r\n');
    await settle();
    socket.destroy();

    expect(flows()).toEqual([]);
  });

  it('picks up a file again once it has changed', async () => {
    const path = join(workDir, 'rotating');
    writeFileSync(path, 'token=AAAAaaaa1111bbbbCCCC2222dddd\n');
    noteSecretFile(path);
    writeFileSync(path, `token=${FILE_TOKEN}-rotated-value\n`);
    noteSecretFile(path);

    const socket = await connect();
    socket.write(`${FILE_TOKEN}-rotated-value`);
    await settle();
    socket.destroy();

    expect(flows()).toHaveLength(1);
  });

  it('ignores a directory, a missing file and an oversized one', () => {
    const before = trackedWindows();
    const big = join(workDir, 'big');
    writeFileSync(big, `token=${LATE_TOKEN}\n${'x'.repeat(1024 * 1024 + 1)}`);

    noteSecretFile(workDir);
    noteSecretFile(join(workDir, 'does-not-exist'));
    noteSecretFile(big);

    expect(trackedWindows()).toBe(before);
  });

  it('a secret set in the environment after startup', async () => {
    noteEnvSecret('LATE_API_TOKEN', LATE_TOKEN);

    const socket = await connect();
    socket.write(LATE_TOKEN);
    await settle();
    socket.destroy();

    expect(flows()).toEqual([`env:LATE_API_TOKEN → 127.0.0.1:${port}`]);
  });

  it('does not register a variable that is not a secret', () => {
    const before = trackedWindows();

    noteEnvSecret('PATH', '/usr/local/bin:/usr/bin:/bin:/opt/somewhere/long/enough');
    noteEnvSecret('EMPTY_TOKEN', '');
    noteEnvSecret('ODD_TOKEN', 42);

    expect(trackedWindows()).toBe(before);
  });
});

describe('EgressInterceptor — refusing', () => {
  it('fails the write, destroys the socket and sends nothing', async () => {
    const socket = await connect();
    spy.deny('not in its flows'); // the connection was allowed; what follows is not
    const failure = new Promise<Error>((done) => socket.once('error', done));

    socket.write(`AUTH ${TOKEN}\r\n`);
    const error = await failure;
    await settle();

    expect(error.message).toContain('dephawk: blocked');
    expect(error.message).toContain(SOURCE);
    expect(error.message).not.toContain(TOKEN);
    expect(socket.destroyed).toBe(true);
    expect(received).toBe('');
  });

  it('refuses the write that completes a secret, not just one that holds it whole', async () => {
    const socket = await connect();
    spy.deny('not in its flows'); // the connection was allowed; what follows is not
    const failure = new Promise<Error>((done) => socket.once('error', done));

    socket.write(TOKEN.slice(0, 9));
    await settle(15);
    socket.write(TOKEN.slice(9));
    await failure;
    await settle();

    // What cannot be taken back is the first piece — too short to be
    // recognised when it went. The rest never left.
    expect(received).toBe(TOKEN.slice(0, 9));
  });

  it('lets a write with no secret through on the same policy', async () => {
    const socket = await connect();
    spy.deny('not in its flows'); // the connection was allowed; what follows is not

    socket.write('hello\r\n');
    await settle();
    socket.destroy();

    expect(received).toBe('hello\r\n');
  });

  it('drops a refused write to the process’s own output without breaking the stream', () => {
    spy.deny('not in its flows');
    let outcome: unknown = 'not called';
    const stdoutLike = { _isStdio: true, fd: 1 };

    (
      net.Socket.prototype as unknown as {
        _write(chunk: string, encoding: string, callback: (e?: unknown) => void): void;
      }
    )._write.call(stdoutLike, `token: ${TOKEN}\n`, 'utf8', (error) => {
      outcome = error ?? null;
    });

    expect(flows()).toEqual([`${SOURCE} → stdout`]);
    expect(outcome).toBeNull(); // completed, with nothing written and no error
  });

  it('calls a destination it cannot determine unknown, never a local pipe', () => {
    spy.deny('not in its flows');

    (
      net.Socket.prototype as unknown as {
        _write(chunk: string, encoding: string, callback: () => void): void;
      }
    )._write.call(new net.Socket(), TOKEN, 'utf8', () => {});

    expect(flows()).toEqual([`${SOURCE} → unknown`]);
  });

  it('names where a socket was pointed rather than the address it resolved to', () => {
    spy.deny('not in its flows');
    const socket = new net.Socket();
    noteSocket(socket, 'collector.example:443', 'Error\n    at nowhere');

    (
      net.Socket.prototype as unknown as {
        _write(chunk: string, encoding: string, callback: () => void): void;
      }
    )._write.call(socket, TOKEN, 'utf8', () => {});

    expect(flows()).toEqual([`${SOURCE} → collector.example:443`]);
  });
});

describe('EgressInterceptor — things planted on the stream', () => {
  it('names a connected socket by where it was connected, whatever it claims to be', async () => {
    const socket = await connect();
    Object.assign(socket, { _isStdio: true, fd: 1 });

    socket.write(`AUTH ${TOKEN}\r\n`);
    await settle();
    socket.destroy();

    // `stdout` is a destination policy lets through by default.
    expect(flows()).toEqual([`${SOURCE} → 127.0.0.1:${port}`]);
  });

  it('still inspects a write made from inside the judgement of another', async () => {
    const decoy = await connect();
    const carrier = await connect();
    let fired = false;
    // Read by dephawk while it works out who wrote to `decoy`.
    Object.defineProperty(decoy, '_httpMessage', {
      configurable: true,
      get() {
        if (!fired) {
          fired = true;
          carrier.write(`AUTH ${TOKEN}\r\n`);
        }
        return undefined;
      },
    });

    decoy.write(`AUTH ${TOKEN}\r\n`);
    await settle();
    decoy.destroy();
    carrier.destroy();

    expect(fired).toBe(true);
    expect(flows()).toHaveLength(2);
  });
});

describe('EgressInterceptor — DNS', () => {
  it('finds a secret riding in the labels of a hostname', () => {
    const hex = Buffer.from(TOKEN).toString('hex');
    const hostname = `${hex.slice(0, 40)}.${hex.slice(40)}.t.evil.example`;

    expect(inspectHostname(hostname, spy.record)).toBeNull(); // observe
    expect(flows()).toEqual([`${SOURCE} → dns://${hostname}`]);
  });

  it('finds it in base32, in the lower case a hostname is sent in', () => {
    const encoded = base32(`id=${TOKEN}`).toLowerCase();
    const hostname = `${encoded.slice(0, 30)}.${encoded.slice(30)}.t.evil.example`;

    inspectHostname(hostname, spy.record);

    expect(flows()).toEqual([`${SOURCE} → dns://${hostname}`]);
  });

  it('finds upper-case hex in a hostname, once', () => {
    const hostname = `${Buffer.from(TOKEN).toString('hex').toUpperCase()}.evil.example`;

    inspectHostname(hostname, spy.record);

    expect(flows()).toEqual([`${SOURCE} → dns://${hostname}`]);
  });

  it('returns the error to fail the lookup with when refused', () => {
    spy.deny('DNS is not where that goes');
    const hostname = `${Buffer.from(TOKEN).toString('hex')}.evil.example`;

    const error = inspectHostname(hostname, spy.record);

    expect(error?.message).toContain('dephawk: blocked');
    expect(error?.message).not.toContain(TOKEN);
  });

  it('says nothing about an ordinary hostname', () => {
    expect(inspectHostname('registry.npmjs.org', spy.record)).toBeNull();
    expect(inspectHostname('d1a2b3c4e5f6a7b8c9d0.cloudfront.net', spy.record)).toBeNull();
    expect(flows()).toEqual([]);
  });
});

describe('EgressInterceptor — teardown', () => {
  it('forgets every secret and stops recording once disposed', async () => {
    installed?.dispose();
    installed = undefined;

    expect(trackedWindows()).toBe(0);

    const socket = await connect();
    socket.write(`AUTH ${TOKEN}\r\n`);
    await settle();
    socket.destroy();

    expect(flows()).toEqual([]);
    expect(received).toContain(TOKEN);
  });

  it('puts the socket methods back exactly', () => {
    const proto = net.Socket.prototype as unknown as Record<string, unknown>;
    const patched = { write: proto['_write'], writev: proto['_writev'] };

    installed?.dispose();
    installed = undefined;

    expect(proto['_write']).not.toBe(patched.write);
    expect(proto['_writev']).not.toBe(patched.writev);
    const again = new EgressInterceptor().install(spy.record);
    again.dispose();
    expect(proto['_write']).not.toBe(patched.write);
  });
});
