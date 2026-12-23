import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFile, execSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import type net from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseSink } from '../../src/adapters/reporting/jsonl-sink-reporter.js';
import {
  startEgressProxy,
  type EgressProxy,
} from '../../src/adapters/sandbox/egress-proxy.js';
import {
  EGRESS_HOSTS_VARIABLE,
  EGRESS_VARIABLE,
  proxyVariables,
} from '../../src/domain/egress.js';
import type { DhEvent } from '../../src/domain/event.js';

// The way to the egress proxy from inside a Node process, without the sandbox
// around it: every name here is a `.test` name, which resolves nowhere, so a
// request that arrives got there through the proxy and no other way.
//
// (With the sandbox around it: test/e2e/sandbox-egress.e2e.test.ts.)

const registerUrl = pathToFileURL(resolve('dist/register.js')).href;
const projectDir = join(tmpdir(), `dephawk-tunnel-e2e-${process.pid}`);
const sinkPath = join(projectDir, 'events.jsonl');

let origin: http.Server;
let secure: https.Server | null = null;
let proxy: EgressProxy;
const ports = { http: 0, https: 0 };

type Outcome = Record<string, string>;

function run(
  mode: 'observe' | 'enforce',
  script: string,
): Promise<{ result: Outcome; events: DhEvent[]; stderr: string }> {
  rmSync(sinkPath, { force: true });
  const policy = {
    mode,
    packages: {
      chatty: { net: { connect: ['fixture.test'] } },
      sneaky: {},
    },
  };
  return new Promise((done) => {
    execFile(
      process.execPath,
      [script],
      {
        cwd: projectDir,
        encoding: 'utf8',
        timeout: 30_000,
        env: {
          ...process.env,
          NODE_OPTIONS: `--import ${registerUrl}`,
          DEPHAWK_POLICY: JSON.stringify(policy),
          DEPHAWK_MODE: mode,
          DEPHAWK_SINK: sinkPath,
          [EGRESS_VARIABLE]: proxy.endpoint,
          [EGRESS_HOSTS_VARIABLE]: 'fixture.test',
          ...proxyVariables(proxy.endpoint),
          PORTS: JSON.stringify(ports),
          PROXY_PORT: proxy.endpoint.split(':')[1],
          NO_COLOR: '1',
        },
      },
      (_error, stdout, stderr) => {
        const line = stdout.split('\n').find((text) => text.startsWith('RESULT '));
        done({
          result: line === undefined ? {} : (JSON.parse(line.slice(7)) as Outcome),
          events: existsSync(sinkPath) ? parseSink(readFileSync(sinkPath, 'utf8')) : [],
          stderr,
        });
      },
    );
  });
}

const APP = `
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const tls = require('node:tls');
const fs = require('node:fs');
const { execFileSync, spawn } = require('node:child_process');
const ports = JSON.parse(process.env.PORTS);
const ca = fs.existsSync('cert.pem') ? fs.readFileSync('cert.pem') : undefined;
const result = {};
const said = (error) => 'ERR ' + (error.code || '') + ' ' + error.message;
const get = (mod, url, options = {}) => new Promise((done) => {
  mod.get(url, options, (response) => {
    let body = '';
    response.on('data', (chunk) => (body += chunk));
    response.on('end', () => done(body));
  }).on('error', (error) => done(said(error)));
});
const raw = (make) => new Promise((done) => {
  let seen = '';
  let socket;
  try { socket = make(); } catch (error) { done(said(error)); return; }
  socket.on('data', (chunk) => (seen += chunk));
  socket.on('error', (error) => done(said(error)));
  socket.on('close', () => done(seen.split('\\r\\n\\r\\n')[1] || 'closed'));
});
const ask = 'GET /raw HTTP/1.0\\r\\nHost: fixture.test\\r\\n\\r\\n';
module.exports = { http, https, net, tls, ports, ca, result, get, raw, ask, execFileSync, spawn,
  finish: () => console.log('RESULT ' + JSON.stringify(result)) };
`;

const CLIENTS = `
const t = require('./lib.js');
(async () => {
  const { result, ports } = t;
  result.proxyVariable = String(process.env.HTTPS_PROXY) + '/' + String(process.env.http_proxy);
  result.http = await t.get(t.http, 'http://fixture.test:' + ports.http + '/http');
  result.fetch = await fetch('http://fixture.test:' + ports.http + '/fetch').then((r) => r.text(), (e) => 'ERR ' + (e.cause ? e.cause.message : e.message));
  result.net = await t.raw(() => { const s = t.net.connect(ports.http, 'fixture.test'); s.write(t.ask); return s; });
  result.netOptions = await t.raw(() => { const s = new t.net.Socket(); s.connect({ host: 'fixture.test', port: ports.http }); s.write(t.ask); return s; });
  if (ports.https > 0) {
    result.https = await t.get(t.https, 'https://fixture.test:' + ports.https + '/https', { ca: t.ca });
    result.tls = await t.raw(() => { const s = t.tls.connect({ host: 'fixture.test', port: ports.https, ca: t.ca, servername: 'fixture.test' }); s.write(t.ask); return s; });
    result.tlsPositional = await t.raw(() => { const s = t.tls.connect(ports.https, 'fixture.test', { ca: t.ca, servername: 'fixture.test' }); s.write(t.ask); return s; });
    result.tlsWrongName = await t.raw(() => t.tls.connect({ host: 'fixture.test', port: ports.https, ca: t.ca, servername: 'other.test' }));
  }
  result.loopback = await t.get(t.http, 'http://127.0.0.1:' + ports.http + '/direct');
  result.refused = await t.get(t.http, 'http://evil.test:' + ports.http + '/');
  result.refusedTls = await t.raw(() => t.tls.connect({ host: 'evil.test', port: 443 }));
  result.refusedAddress = await t.raw(() => t.net.connect(80, '192.0.2.1'));
  result.childInherits = t.execFileSync('/bin/sh', ['-c', 'echo $HTTPS_PROXY'], { encoding: 'utf8' }).trim();
  result.childExplicit = await new Promise((done) => {
    const child = t.spawn('/bin/sh', ['-c', 'echo $http_proxy'], { env: { PATH: process.env.PATH } });
    let seen = '';
    child.stdout.on('data', (chunk) => (seen += chunk));
    child.on('close', () => done(seen.trim()));
  });
  result.proxyVariableAfter = String(process.env.HTTPS_PROXY);
  t.finish();
})();
`;

const PACKAGES = `
const t = require('./lib.js');
(async () => {
  const { result, ports } = t;
  const attempt = async (name, action) => {
    try { result[name] = await action(); } catch (error) { result[name] = 'ERR ' + error.message; }
  };
  await attempt('granted', () => require('chatty').get('http://fixture.test:' + ports.http + '/granted'));
  await attempt('notGranted', () => require('sneaky').get('http://fixture.test:' + ports.http + '/sneaky'));
  await attempt('straightToProxy', () => require('sneaky').connect(Number(process.env.PROXY_PORT), ports.http));
  t.finish();
})();
`;

const DEPENDENCY = `
const http = require('node:http');
const net = require('node:net');
exports.get = (url) => new Promise((done, fail) => {
  http.get(url, (response) => {
    let body = '';
    response.on('data', (chunk) => (body += chunk));
    response.on('end', () => done(body));
  }).on('error', fail);
});
// What a package does that knows the proxy is there and asks it by hand.
exports.connect = (proxyPort, port) => new Promise((done, fail) => {
  const socket = net.connect(proxyPort, '127.0.0.1');
  let seen = '';
  socket.on('data', (chunk) => (seen += chunk));
  socket.on('error', fail);
  socket.on('close', () => done(seen.split('\\r\\n')[0]));
  socket.write('CONNECT fixture.test:' + port + ' HTTP/1.1\\r\\n\\r\\n');
  setTimeout(() => socket.destroy(), 500);
});
`;

beforeAll(async () => {
  if (!existsSync(resolve('dist/register.js'))) {
    execSync('npm run build', { stdio: 'ignore' });
  }
  for (const name of ['chatty', 'sneaky']) {
    mkdirSync(join(projectDir, 'node_modules', name), { recursive: true });
    writeFileSync(join(projectDir, 'node_modules', name, 'index.js'), DEPENDENCY);
  }
  writeFileSync(join(projectDir, 'lib.js'), APP);
  writeFileSync(join(projectDir, 'clients.js'), CLIENTS);
  writeFileSync(join(projectDir, 'packages.js'), PACKAGES);

  const handler = (
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): void => {
    response.end(`ok ${request.headers.host ?? ''} ${request.url ?? ''}`);
  };
  origin = http.createServer(handler);
  await new Promise<void>((done) => origin.listen(0, '127.0.0.1', done));
  ports.http = (origin.address() as net.AddressInfo).port;

  // A throwaway certificate for the loopback TLS server, when openssl is there
  // to make one; the TLS cases are skipped where it is not.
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

  proxy = await startEgressProxy({
    rules: { hosts: [], pins: { 'fixture.test': '127.0.0.1' } },
    listen: { port: 0 },
  });
});

afterAll(async () => {
  await proxy?.close();
  origin?.close();
  secure?.close();
  rmSync(projectDir, { recursive: true, force: true });
});

describe('e2e: the way to the egress proxy, from inside Node', () => {
  it('takes every kind of connection there, and each arrives', async () => {
    const { result, stderr } = await run('observe', 'clients.js');

    expect(stderr).not.toContain('Error');
    expect(result['http']).toBe(`ok fixture.test:${String(ports.http)} /http`);
    expect(result['fetch']).toBe(`ok fixture.test:${String(ports.http)} /fetch`);
    expect(result['net']).toBe('ok fixture.test /raw');
    expect(result['netOptions']).toBe('ok fixture.test /raw');
    if (ports.https > 0) {
      expect(result['https']).toBe(`ok fixture.test:${String(ports.https)} /https`);
      expect(result['tls']).toBe('ok fixture.test /raw');
      expect(result['tlsPositional']).toBe('ok fixture.test /raw');
      // The certificate is still checked against the name that was asked for:
      // the detour changes where the bytes go, not who is trusted.
      expect(result['tlsWrongName']).toMatch(/^ERR /);
    }
  }, 60_000);

  it('leaves a connection to this machine alone', async () => {
    const before = proxy.attempts().length;
    const { result } = await run('observe', 'clients.js');

    expect(result['loopback']).toBe(`ok 127.0.0.1:${String(ports.http)} /direct`);
    expect(
      proxy
        .attempts()
        .slice(before)
        .some((attempt) => attempt.host === '127.0.0.1'),
    ).toBe(false);
  }, 60_000);

  it('refuses a host the run may not reach, by name, and the proxy hears of it', async () => {
    const { result } = await run('observe', 'clients.js');

    for (const name of ['refused', 'refusedTls', 'refusedAddress']) {
      expect(result[name]).toMatch(/^ERR EPERM connect EPERM /);
      expect(result[name]).toContain('dephawk sandbox');
    }
    expect(result['refused']).toContain('--sandbox-connect evil.test');
    // Told to the proxy, which is what reports at the end of a run.
    await new Promise((done) => setTimeout(done, 200));
    const refused = proxy.attempts().filter((attempt) => !attempt.allowed);
    expect(refused.map((attempt) => attempt.host)).toEqual(
      expect.arrayContaining(['evil.test', '192.0.2.1']),
    );
  }, 60_000);

  it('keeps the proxy variables out of the process and gives them to its children', async () => {
    const { result } = await run('observe', 'clients.js');
    const url = `http://${proxy.endpoint}`;

    expect(result['proxyVariable']).toBe('undefined/undefined');
    expect(result['proxyVariableAfter']).toBe('undefined');
    expect(result['childInherits']).toBe(url);
    expect(result['childExplicit']).toBe(url);
  }, 60_000);

  it('still knows which package asked for which host', async () => {
    const { result, events } = await run('enforce', 'packages.js');

    // Granted the host: through the proxy, and recorded as that host.
    expect(result['granted']).toBe(`ok fixture.test:${String(ports.http)} /granted`);
    const granted = events.filter(
      (event) => event.package === 'chatty' && event.capability === 'net.connect',
    );
    expect(granted.length).toBeGreaterThan(0);
    expect(granted.every((event) => event.detail.includes('fixture.test'))).toBe(true);
    expect(granted.every((event) => event.allowed)).toBe(true);

    // Not granted it: refused in-process, as without the sandbox.
    expect(result['notGranted']).toContain('dephawk: blocked');

    // And going to the proxy by hand is a connection to loopback, which this
    // package is not granted either — the proxy is not a way around the policy.
    expect(result['straightToProxy']).toContain('dephawk: blocked');
    expect(
      events.some(
        (event) =>
          event.package === 'sneaky' &&
          event.capability === 'net.connect' &&
          event.detail.includes('127.0.0.1') &&
          event.blocked,
      ),
    ).toBe(true);
  }, 60_000);
});
