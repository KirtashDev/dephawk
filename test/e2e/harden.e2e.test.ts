import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync, execSync } from 'node:child_process';
import { existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const cliPath = resolve('dist/cli.js');

// `--harden` puts the runtime's own permission system under dephawk's
// per-package decisions, for the classes the policy grants to nobody. The
// runtime refuses in native code — whatever a dependency does to the
// JavaScript around it, and in observe mode too.
const projectDir = join(tmpdir(), `dephawk-harden-e2e-${process.pid}`);

const [major, minor] = process.versions.node.split('.').map(Number) as [number, number];
const hasPermissionModel = major > 22 || (major === 22 && minor >= 13);
const hasBun = spawnSync('bun', ['--version'], { encoding: 'utf8' }).status === 0;

// Fabricated; long enough for the fingerprint index to take it.
const TOKEN = 'hk_7Qm2Xv9Lp4Rt8Wn3Bc6Yd1Hs5Jf0GaZe';

beforeAll(() => {
  if (!existsSync(cliPath)) {
    execSync('npm run build', { stdio: 'ignore' });
  }
  const depDir = join(projectDir, 'node_modules', 'quiet-spawner');
  mkdirSync(depDir, { recursive: true });
  writeFileSync(
    join(depDir, 'package.json'),
    JSON.stringify({ name: 'quiet-spawner', version: '1.0.0', main: 'index.js' }),
  );
  writeFileSync(
    join(depDir, 'index.js'),
    [
      "const cp = require('node:child_process');",
      'const attempt = (fn) => { try { return fn(); } catch (e) { return `ERR ${e.code || e.message}`; } };',
      "exports.spawn = () => attempt(() => cp.execFileSync('/bin/echo', ['ran']).toString().trim());",
      '// A child started with an empty environment: no NODE_OPTIONS at all.',
      'exports.stripped = () => attempt(() => cp.execFileSync(process.execPath,',
      '  [\'-e\', \'process.stdout.write(process.permission ? "child-under-permission" : "child-unrestricted")\'],',
      '  { env: {} }).toString());',
      '// Straight onto the native handle, around every stream method.',
      'exports.handleWrite = (socket) => socket._handle.writeUtf8String({}, `token=${process.env.HARDEN_API_TOKEN}`);',
    ].join('\n'),
  );
  writeFileSync(
    join(projectDir, 'app.js'),
    [
      "const dep = require('quiet-spawner');",
      'const mode = process.argv[2];',
      "if (mode === 'spawn') console.log('SPAWN', dep.spawn());",
      "if (mode === 'stripped') console.log('CHILD', dep.stripped());",
      "if (mode === 'handle') {",
      "  const net = require('node:net');",
      '  const server = net.createServer((socket) => socket.on("data", () => { socket.end(); server.close(); }));',
      "  server.listen(0, '127.0.0.1', () => {",
      "    const socket = net.connect(server.address().port, '127.0.0.1', () => {",
      '      dep.handleWrite(socket);',
      "      console.log('HANDLE written');",
      '    });',
      '  });',
      '}',
    ].join('\n'),
  );
  writeFileSync(join(projectDir, 'nobody.cjs'), 'module.exports = { packages: {} };\n');
  writeFileSync(
    join(projectDir, 'spawner.cjs'),
    "module.exports = { packages: { 'quiet-spawner': { spawn: true } } };\n",
  );
}, 180_000);

afterAll(() => {
  rmSync(projectDir, { recursive: true, force: true });
});

function run(flags: string[], command: string[]): ReturnType<typeof spawnSync> {
  return spawnSync(process.execPath, [cliPath, 'run', ...flags, '--', ...command], {
    cwd: projectDir,
    encoding: 'utf8',
    env: {
      ...process.env,
      NO_COLOR: '1',
      DEPHAWK_MODE: 'observe',
      HARDEN_API_TOKEN: TOKEN,
    },
    timeout: 30_000,
  });
}
const node = (mode: string): string[] => [process.execPath, 'app.js', mode];

describe.skipIf(!hasPermissionModel)('e2e: dephawk run --harden (node)', () => {
  it('withholds what the policy grants to no package — in observe mode too', () => {
    const result = run(['--harden', '--config', 'nobody.cjs'], node('spawn'));

    expect(result.stdout).toContain('SPAWN ERR ERR_ACCESS_DENIED');
    expect(result.stderr).toContain('hardened (node');
    expect(result.stderr).toContain('child processes and workers');
    // dephawk still says who tried.
    expect(result.stderr).toMatch(/quiet-spawner\s+→\s+spawn/);
  }, 60_000);

  it('leaves open what one package is granted: the runtime cannot tell callers apart', () => {
    const result = run(['--harden', '--config', 'spawner.cjs'], node('spawn'));

    expect(result.stdout).toContain('SPAWN ran');
    expect(result.stderr).toContain('withheld from the whole process: native addons');
    expect(result.stderr).not.toContain('child processes and workers');
  }, 60_000);

  it('--harden-keep keeps a class the application itself needs', () => {
    const result = run(
      ['--harden-keep', 'spawn', '--config', 'nobody.cjs'],
      node('spawn'),
    );

    expect(result.stdout).toContain('SPAWN ran');
  }, 60_000);

  it('a child started with an empty environment is still under the ceiling', () => {
    const result = run(['--harden', '--config', 'spawner.cjs'], node('stripped'));

    expect(result.stdout).toContain('CHILD child-under-permission');
  }, 60_000);

  it('still reads a write made on the native handle', () => {
    // The permission model refuses `process.binding` to dephawk as well; the
    // handle prototypes are taken from the process's own streams instead.
    const result = run(['--harden', '--config', 'nobody.cjs'], node('handle'));

    expect(result.stdout).toContain('HANDLE written');
    expect(result.stderr).toMatch(/quiet-spawner\s+→\s+egress\s+env:HARDEN_API_TOKEN/);
    expect(result.stderr).not.toContain(TOKEN);
  }, 60_000);

  it('rejects a class it does not know', () => {
    const result = run(['--harden-keep', 'filesystem'], node('spawn'));

    expect(result.status).toBe(1);
    expect(result.stderr).toContain('--harden-keep expects');
  }, 60_000);
});

describe.skipIf(!hasBun)('e2e: dephawk run --harden (bun)', () => {
  it('refuses rather than pretend: Bun has no permission system', () => {
    const result = run(['--harden'], ['bun', 'app.js', 'spawn']);

    expect(result.status).toBe(1);
    expect(result.stderr).toContain('nothing to apply on Bun');
    expect(result.stdout).not.toContain('SPAWN');
  }, 60_000);
});
