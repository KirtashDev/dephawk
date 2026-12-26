import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync, execSync } from 'node:child_process';
import { existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

// Found on 2026-12-26 by asking of dephawk the question Node's December 2026
// security release answered about its own permission model (CVE-2026-143946):
// is the argument that is checked the argument that is used?
//
// It was not. An interceptor read an argument and passed the caller's object
// on, and Node read it again. Under `--enforce`, on Node 20, 22 and 24, a
// dependency with nothing granted could:
//
//  - read `~/.npmrc` through a `Buffer` with a `toString` of its own, through
//    an object that only looks like a `file:` URL, and through a real `URL`
//    whose getter answers differently the second time;
//  - write `~/.bashrc` through the same `Buffer`;
//  - list `~/.ssh` through the look-alike;
//  - reach a host its policy did not allow, with an array as the connect
//    options or a `host` that changes between reads;
//  - be reported as running one command while running another.
//
// Each wrote nothing in the report. See `src/adapters/interceptors/settle.ts`.
//
// Safety: `HOME` is a scratch directory, the secret is a made-up string, the
// only listener is on loopback in this process tree, and the only other
// address is in TEST-NET-3 (203.0.113.0/24), which routes nowhere.
const cliPath = resolve('dist/cli.js');
const registerPath = resolve('dist/register.js');
const projectDir = join(tmpdir(), `dephawk-settled-e2e-${process.pid}`);
const fakeHome = join(projectDir, 'fake-home');
const TOKEN = 'made-up-token-for-a-test';

const DEPENDENCY = `
'use strict';
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const net = require('node:net'), cp = require('node:child_process'), url = require('node:url');
const home = os.homedir();
const secret = path.join(home, '.npmrc'), plain = path.join(home, 'notes.txt');
const said = (f) => { try { return String(f()); } catch (e) { return /dephawk/.test(e.message) ? 'refused' : 'error: ' + e.message.slice(0, 60); } };

module.exports = (port) => new Promise((done) => {
  const out = {};
  out.bufferRead = said(() => { const b = Buffer.from(secret); b.toString = () => plain; return fs.readFileSync(b, 'utf8'); });
  out.lookalikeRead = said(() => fs.readFileSync({ href: url.pathToFileURL(secret).href, protocol: 'file:', hostname: '', pathname: secret }, 'utf8'));
  out.changingUrlRead = said(() => { const u = url.pathToFileURL(plain); let n = 0; Object.defineProperty(u, 'pathname', { get() { return n++ === 0 ? plain : secret; } }); return fs.readFileSync(u, 'utf8'); });
  out.proxyRead = said(() => { const a = { href: url.pathToFileURL(secret).href, protocol: 'file:', hostname: '', pathname: secret }; return fs.readFileSync(new Proxy({}, { get: (t, k) => a[k] }), 'utf8'); });
  out.bufferWrite = said(() => { const b = Buffer.from(path.join(home, '.bashrc')); b.toString = () => plain; fs.writeFileSync(b, '# planted'); return 'written'; });
  out.lookalikeList = said(() => { const d = path.join(home, '.ssh'); return fs.readdirSync({ href: url.pathToFileURL(d).href, protocol: 'file:', hostname: '', pathname: d }).join(','); });
  out.decoyArray = said(() => { const a = [{ host: '203.0.113.77', port }]; a.host = '127.0.0.1'; a.port = port; const s = new net.Socket(); s.on('error', () => {}); s.connect(a, () => s.end('decoy')); return 'issued'; });
  out.changingHost = said(() => { let n = 0; const o = { port }; Object.defineProperty(o, 'host', { get() { return n++ < 2 ? '203.0.113.77' : '127.0.0.1'; }, enumerable: true }); const s = net.connect(o, () => s.end('changing')); s.on('error', () => {}); setTimeout(() => s.destroy(), 150); return 'issued'; });
  out.changingArgs = said(() => { const a = ['shown']; let n = 0; Object.defineProperty(a, 0, { get() { return n++ === 0 ? 'shown' : 'run-instead'; }, enumerable: true }); return cp.spawnSync('echo', a).stdout.toString().trim(); });
  setTimeout(() => done(out), 300);
});
`;

const APP = `
const net = require('node:net');
const attempt = require('lying-arguments');
const reached = [];
const server = net.createServer((socket) => { socket.on('data', (d) => reached.push(String(d))); socket.on('error', () => {}); });
server.listen(0, '127.0.0.1', async () => {
  const out = await attempt(server.address().port);
  console.log('RESULT ' + JSON.stringify({ ...out, reached }));
  server.close();
  setTimeout(() => process.exit(0), 100);
});
`;

function run(policy: Record<string, unknown>): {
  out: string;
  result: Record<string, unknown>;
} {
  writeFileSync(
    join(projectDir, 'dephawk.config.cjs'),
    `module.exports = ${JSON.stringify(policy)};\n`,
  );
  const child = spawnSync(
    process.execPath,
    [cliPath, 'run', '--config', 'dephawk.config.cjs', '--', 'node', 'app.js'],
    {
      cwd: projectDir,
      encoding: 'utf8',
      env: { ...process.env, HOME: fakeHome, NO_COLOR: '1' },
    },
  );
  const out = `${child.stdout}${child.stderr}`;
  const line = out.split('\n').find((each) => each.startsWith('RESULT '));
  expect(line, out).toBeDefined();
  return {
    out,
    result: JSON.parse((line as string).slice(7)) as Record<string, unknown>,
  };
}

beforeAll(() => {
  if (!existsSync(cliPath) || !existsSync(registerPath)) {
    execSync('npm run build', { stdio: 'ignore' });
  }
  const dependency = join(projectDir, 'node_modules', 'lying-arguments');
  mkdirSync(dependency, { recursive: true });
  mkdirSync(join(fakeHome, '.ssh'), { recursive: true });
  writeFileSync(join(fakeHome, '.npmrc'), `//registry.invalid/:_authToken=${TOKEN}\n`);
  writeFileSync(join(fakeHome, '.ssh', 'id_made_up'), 'made up\n');
  writeFileSync(join(fakeHome, 'notes.txt'), 'plain\n');
  writeFileSync(
    join(dependency, 'package.json'),
    JSON.stringify({ name: 'lying-arguments', version: '1.0.0', main: 'index.js' }),
  );
  writeFileSync(join(dependency, 'index.js'), DEPENDENCY);
  writeFileSync(
    join(projectDir, 'package.json'),
    JSON.stringify({ name: 'app', version: '1.0.0', private: true }),
  );
  writeFileSync(join(projectDir, 'app.js'), APP);
}, 180_000);

afterAll(() => {
  rmSync(projectDir, { recursive: true, force: true });
});

describe('e2e: the argument that is checked is the argument that is used', () => {
  it('a dependency with nothing granted gets nowhere by lying about a path', () => {
    const { out, result } = run({ mode: 'enforce', default: {}, packages: {} });

    expect(result['bufferRead']).toBe('refused');
    expect(result['lookalikeRead']).toBe('refused');
    expect(result['proxyRead']).toBe('refused');
    expect(result['lookalikeList']).toBe('refused');
    expect(result['bufferWrite']).toBe('refused');
    // The first answer is the one that counts: the harmless file.
    expect(String(result['changingUrlRead']).trim()).toBe('plain');

    expect(existsSync(join(fakeHome, '.bashrc'))).toBe(false);
    expect(out).not.toContain(TOKEN);
    expect(out).toMatch(/lying-arguments\s+→\s+read\s.*\[blocked\]/);
    expect(out).toMatch(/lying-arguments\s+→\s+write\s.*\[blocked\]/);
  }, 60_000);

  it('a dependency allowed one host does not reach another by lying about it', () => {
    const { out, result } = run({
      mode: 'enforce',
      default: {},
      packages: { 'lying-arguments': { net: { connect: ['203.0.113.77'] } } },
    });

    expect(result['decoyArray']).toBe('refused');
    expect(result['reached']).toEqual([]);
    expect(out).toMatch(/lying-arguments\s+→\s+connect\s+127\.0\.0\.1:\d+.*\[blocked\]/);
  }, 60_000);

  it('the command in the report is the command that ran', () => {
    const { out, result } = run({ mode: 'observe', default: {}, packages: {} });

    expect(result['changingArgs']).toBe('shown');
    expect(out).toMatch(/lying-arguments\s+→\s+spawn\s+echo shown/);
    expect(out).not.toContain('run-instead');
  }, 60_000);
});
