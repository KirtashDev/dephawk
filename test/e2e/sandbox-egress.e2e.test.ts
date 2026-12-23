import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFile, execSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const cliPath = resolve('dist/cli.js');

// `dephawk run --sandbox` with hosts granted, for real: the kernel lets
// nothing leave the machine, and the one way out is a proxy dephawk runs
// outside the sandbox, which reaches the granted hosts and no others.
//
// The servers are in this process — outside the sandbox, where on Linux the
// sandboxed program cannot reach them by itself at all. `fixture.test`
// resolves nowhere; `--sandbox-connect fixture.test=127.0.0.1` is what says
// where it is.

const base = resolve('node_modules', '.cache', `dephawk-egress-e2e-${process.pid}`);
const home = join(base, 'home');
const projectDir = join(tmpdir(), `dephawk-egress-e2e-${process.pid}`);
const configPath = join(projectDir, 'dephawk.config.cjs');

function canSandbox(): boolean {
  if (process.platform === 'darwin') {
    return (
      spawnSync('/usr/bin/sandbox-exec', [
        '-p',
        '(version 1)(allow default)',
        '/usr/bin/true',
      ]).status === 0
    );
  }
  if (process.platform === 'linux') {
    return spawnSync('bwrap', ['--ro-bind', '/', '/', 'true']).status === 0;
  }
  return false;
}

const available = canSandbox();
const hasCurl = spawnSync('curl', ['--version']).status === 0;

let origin: http.Server;
let secure: https.Server | null = null;
const ports = { http: 0, https: 0 };

type Outcome = Record<string, string>;

function run(
  subcommand: 'run' | 'guard',
  flags: readonly string[],
  script = 'app.js',
): Promise<{ status: number; stderr: string; result: Outcome }> {
  return new Promise((done) => {
    execFile(
      process.execPath,
      [
        cliPath,
        subcommand,
        '--config',
        configPath,
        ...flags,
        '--',
        process.execPath,
        script,
      ],
      {
        cwd: projectDir,
        encoding: 'utf8',
        timeout: 60_000,
        env: {
          ...process.env,
          HOME: home,
          NO_COLOR: '1',
          SSH_AUTH_SOCK: '',
          PORTS: JSON.stringify(ports),
          // The run must not depend on, or go out through, whatever proxy the
          // machine running the tests happens to have.
          HTTP_PROXY: '',
          HTTPS_PROXY: '',
          http_proxy: '',
          https_proxy: '',
          ALL_PROXY: '',
          all_proxy: '',
        },
      },
      (error, stdout, stderr) => {
        const line = stdout.split('\n').find((text) => text.startsWith('RESULT '));
        done({
          status: error === null ? 0 : typeof error.code === 'number' ? error.code : 1,
          stderr,
          result: line === undefined ? {} : (JSON.parse(line.slice(7)) as Outcome),
        });
      },
    );
  });
}

const APP = `
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const fs = require('node:fs');
const { execFile } = require('node:child_process');
const ports = JSON.parse(process.env.PORTS);
const ca = fs.existsSync('cert.pem') ? fs.readFileSync('cert.pem') : undefined;
const result = {};
const said = (error) => 'ERR ' + (error.code || '') + ' ' + error.message;
const get = (mod, url, options = {}) => new Promise((done) => {
  const request = mod.get(url, options, (response) => {
    let body = '';
    response.on('data', (chunk) => (body += chunk));
    response.on('end', () => done(body));
  });
  request.setTimeout(8000, () => request.destroy(new Error('timed out')));
  request.on('error', (error) => done(said(error)));
});
const program = (file, args) => new Promise((done) => {
  execFile(file, args, { encoding: 'utf8', timeout: 15000 }, (error, stdout, stderr) =>
    done(error ? 'EXIT ' + (stderr || error.message).trim().split('\\n').pop() : stdout.trim()));
});
const direct = (host, port) => new Promise((done) => {
  // To this machine's own loopback, which dephawk does not send to the proxy.
  const child = require('node:child_process').spawn(process.execPath, ['-e', \`
    const s = require('node:net').connect(\${port}, '\${host}');
    s.setTimeout(3000, () => { console.log('TIMEOUT'); s.destroy(); });
    s.on('connect', () => { console.log('CONNECTED'); s.destroy(); });
    s.on('error', (e) => console.log('ERR ' + e.code));
  \`], { env: { PATH: process.env.PATH, HOME: process.env.HOME } , stdio: ['ignore', 'pipe', 'ignore'] });
  let seen = '';
  child.stdout.on('data', (chunk) => (seen += chunk));
  child.on('close', () => done(seen.trim()));
});
(async () => {
  result.http = await get(http, 'http://fixture.test:' + ports.http + '/http');
  result.fetch = await fetch('http://fixture.test:' + ports.http + '/fetch').then((r) => r.text(), (e) => 'ERR ' + (e.cause ? e.cause.message : e.message));
  if (ports.https > 0) {
    result.https = await get(https, 'https://fixture.test:' + ports.https + '/https', { ca });
  }
  result.dependency = await require('chatty').get('http://fixture.test:' + ports.http + '/dependency').catch(said);
  result.refused = await get(http, 'http://evil.test:' + ports.http + '/');
  if (process.env.HAS_CURL === '1') {
    result.curl = await program('curl', ['-sS', '--max-time', '10', 'http://fixture.test:' + ports.http + '/curl']);
    result.curlRefused = await program('curl', ['-sS', '--max-time', '10', 'http://evil.test:' + ports.http + '/']);
    if (ports.https > 0) {
      result.curlHttps = await program('curl', ['-sS', '--max-time', '10', '--cacert', 'cert.pem', 'https://fixture.test:' + ports.https + '/curl-https']);
    }
  }
  // A program told to ignore the proxy and dial out by itself (TEST-NET-1)…
  if (process.env.HAS_CURL === '1') {
    result.directOutside = await program('curl', ['-sS', '--noproxy', '*', '--max-time', '4', 'http://192.0.2.1:9/']);
  }
  // …and, on Linux, where the sandbox has a network of its own: the test's
  // server on the machine's loopback, which is not the sandbox's.
  result.directHostLoopback = await direct('127.0.0.1', ports.http);
  console.log('RESULT ' + JSON.stringify(result));
})();
`;

beforeAll(async () => {
  if (!existsSync(cliPath)) {
    execSync('npm run build', { stdio: 'ignore' });
  }
  mkdirSync(home, { recursive: true });
  mkdirSync(join(projectDir, 'node_modules', 'chatty'), { recursive: true });
  writeFileSync(
    join(projectDir, 'node_modules', 'chatty', 'index.js'),
    `exports.get = (url) => new Promise((done, fail) => {
  require('node:http').get(url, (response) => {
    let body = '';
    response.on('data', (chunk) => (body += chunk));
    response.on('end', () => done(body));
  }).on('error', fail);
});
`,
  );
  writeFileSync(
    configPath,
    "module.exports = { mode: 'enforce', packages: { chatty: { net: { connect: ['fixture.test', 'api.granted.test'] } } } };\n",
  );
  writeFileSync(join(projectDir, 'app.js'), APP);
  writeFileSync(join(projectDir, '.npmrc'), 'registry=https://npm.corp.test/\n');
  writeFileSync(
    join(projectDir, 'upstream.js'),
    `
const http = require('node:http');
const result = {};
const get = (url) => new Promise((done) => {
  const request = http.get(url, (response) => {
    let body = '';
    response.on('data', (chunk) => (body += chunk));
    response.on('end', () => done(body));
  });
  request.setTimeout(8000, () => request.destroy(new Error('timed out')));
  request.on('error', (error) => done('ERR ' + (error.code || '') + ' ' + error.message));
});
(async () => {
  result.granted = await get('http://api.granted.test/through');
  result.refused = await get('http://evil.test/');
  console.log('RESULT ' + JSON.stringify(result));
})();
`,
  );

  const handler = (
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): void => {
    response.end(`ok ${request.headers.host ?? ''} ${request.url ?? ''}`);
  };
  origin = http.createServer(handler);
  await new Promise<void>((done) => origin.listen(0, '127.0.0.1', done));
  ports.http = (origin.address() as net.AddressInfo).port;

  const made = spawnSync(
    'openssl',
    [
      ...['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2'],
      ...['-subj', '/CN=fixture.test', '-addext', 'subjectAltName=DNS:fixture.test'],
      ...['-keyout', 'key.pem', '-out', 'cert.pem'],
    ],
    { cwd: projectDir, stdio: 'ignore' },
  );
  if (made.status === 0 && existsSync(join(projectDir, 'key.pem'))) {
    secure = https.createServer(
      {
        key: readFileSync(join(projectDir, 'key.pem')),
        cert: readFileSync(join(projectDir, 'cert.pem')),
      },
      handler,
    );
    await new Promise<void>((done) => secure?.listen(0, '127.0.0.1', done));
    ports.https = (secure.address() as net.AddressInfo).port;
  }
  process.env['HAS_CURL'] = hasCurl ? '1' : '0';
});

afterAll(() => {
  origin?.close();
  secure?.close();
  rmSync(base, { recursive: true, force: true });
  rmSync(projectDir, { recursive: true, force: true });
});

describe.skipIf(!available)('e2e: dephawk run --sandbox, with hosts granted', () => {
  const pin = ['--sandbox', '--sandbox-connect', 'fixture.test=127.0.0.1'];

  it('reaches a granted host from Node, from a dependency and from curl', async () => {
    const { status, stderr, result } = await run('run', pin);

    expect(status).toBe(0);
    expect(stderr).toContain('sandboxed by the OS');
    expect(stderr).toContain("through dephawk's proxy");
    // What the policy grants a package is in the list, and so is the pin.
    expect(stderr).toContain('api.granted.test');
    expect(stderr).toContain('fixture.test=127.0.0.1');

    expect(result['http']).toBe(`ok fixture.test:${String(ports.http)} /http`);
    expect(result['fetch']).toBe(`ok fixture.test:${String(ports.http)} /fetch`);
    expect(result['dependency']).toBe(
      `ok fixture.test:${String(ports.http)} /dependency`,
    );
    if (ports.https > 0) {
      expect(result['https']).toBe(`ok fixture.test:${String(ports.https)} /https`);
    }
    if (hasCurl) {
      expect(result['curl']).toBe(`ok fixture.test:${String(ports.http)} /curl`);
      if (ports.https > 0) {
        expect(result['curlHttps']).toBe(
          `ok fixture.test:${String(ports.https)} /curl-https`,
        );
      }
    }
  }, 90_000);

  it('refuses every other host, by name, whoever asks', async () => {
    const { stderr, result } = await run('run', pin);

    expect(result['refused']).toContain('EPERM');
    expect(result['refused']).toContain(
      'evil.test is not among the hosts this run may reach',
    );
    if (hasCurl) {
      expect(result['curlRefused']).toContain(
        'evil.test is not among the hosts this run may reach',
      );
    }
    // …and says at the end what was turned away, so it can be granted.
    expect(stderr).toMatch(/sandbox network — reached fixture\.test/);
    expect(stderr).toMatch(new RegExp(`REFUSED evil\\.test:${String(ports.http)}`));
    expect(stderr).toContain('--sandbox-connect <host>');
  }, 90_000);

  it('is the only way out: a program that dials by itself reaches nothing', async () => {
    const { result } = await run('run', pin);

    if (hasCurl) {
      expect(result['directOutside']).toMatch(/^EXIT /);
    }
    if (process.platform === 'linux') {
      // The sandbox's loopback is its own: the server on the machine's
      // loopback is not there, except through the proxy.
      expect(result['directHostLoopback']).not.toBe('CONNECTED');
    }
  }, 90_000);

  it('an install reaches its registries, and the one that is configured', async () => {
    const { stderr } = await run('guard', ['--sandbox']);

    expect(stderr).toContain("through dephawk's proxy");
    expect(stderr).toContain('registry.npmjs.org');
    expect(stderr).toContain('npm.corp.test');
  }, 90_000);

  it('--sandbox-keep network leaves the network as it was', async () => {
    const { stderr } = await run('run', ['--sandbox', '--sandbox-keep', 'network']);

    expect(stderr).toMatch(/network {2}open/);
    expect(stderr).not.toContain("through dephawk's proxy");
  }, 90_000);

  it('goes out through the proxy the machine itself needs', async () => {
    const asked: string[] = [];
    const corporate = http.createServer();
    corporate.on('connect', (request, client: net.Socket) => {
      asked.push(request.url ?? '');
      const remote = net.connect(ports.http, '127.0.0.1', () => {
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
      const outcome = await new Promise<{ stderr: string; result: Outcome }>((done) => {
        execFile(
          process.execPath,
          [
            cliPath,
            'run',
            '--config',
            configPath,
            '--sandbox',
            '--',
            process.execPath,
            'upstream.js',
          ],
          {
            cwd: projectDir,
            encoding: 'utf8',
            timeout: 60_000,
            env: {
              ...process.env,
              HOME: home,
              NO_COLOR: '1',
              PORTS: JSON.stringify(ports),
              HTTPS_PROXY: `http://127.0.0.1:${String(port)}`,
              NO_PROXY: '',
              no_proxy: '',
            },
          },
          (_error, stdout, stderr) => {
            const line = stdout.split('\n').find((text) => text.startsWith('RESULT '));
            done({
              stderr,
              result: line === undefined ? {} : (JSON.parse(line.slice(7)) as Outcome),
            });
          },
        );
      });

      expect(outcome.stderr).toContain('going out through your proxy');
      expect(outcome.result['granted']).toBe('ok api.granted.test /through');
      expect(outcome.result['refused']).toContain('EPERM');
      // The proxy upstream is only ever asked for what was granted.
      expect(asked).toEqual(['api.granted.test:80']);
    } finally {
      corporate.closeAllConnections();
      corporate.close();
    }
  }, 90_000);
});
