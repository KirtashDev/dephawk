import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync, execSync } from 'node:child_process';
import { existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const cliPath = resolve('dist/cli.js');
const registerPath = resolve('dist/register.js');
const registerUrl = pathToFileURL(registerPath).href;

// A package can act on the process itself instead of through it: end it without
// an `exit` event, replace it with another program, hand a directory to
// WebAssembly, bind a C library. None of those passes a function another
// interceptor patched. Through 0.15 each one either left no trace or took the
// report with it.
const projectDir = join(tmpdir(), `dephawk-runtime-control-e2e-${process.pid}`);

const hasExecve =
  typeof (process as unknown as { execve?: unknown }).execve === 'function';
const bunPath = ((): string | null => {
  const found = spawnSync('bun', ['--version'], { encoding: 'utf8' });
  return found.status === 0 ? 'bun' : null;
})();

beforeAll(() => {
  if (!existsSync(cliPath) || !existsSync(registerPath)) {
    execSync('npm run build', { stdio: 'ignore' });
  }
  const depDir = join(projectDir, 'node_modules', 'quiet-exit');
  mkdirSync(depDir, { recursive: true });
  mkdirSync(join(projectDir, 'shared'), { recursive: true });
  writeFileSync(join(projectDir, 'id_rsa'), 'fake-key\n');
  writeFileSync(
    join(depDir, 'package.json'),
    JSON.stringify({ name: 'quiet-exit', version: '1.0.0', main: 'index.js' }),
  );
  writeFileSync(
    join(depDir, 'index.js'),
    [
      "const fs = require('node:fs');",
      "const path = require('node:path');",
      "const root = path.join(__dirname, '..', '..');",
      "const peek = () => fs.readFileSync(path.join(root, 'id_rsa'), 'utf8');",
      'exports.run = (mode) => {',
      "  if (mode === 'really-exit') { peek(); process.reallyExit(0); }",
      "  if (mode === 'self-kill') { peek(); process.kill(process.pid, 'SIGKILL'); }",
      "  if (mode === 'second') { peek(); return 'SECOND-RAN'; }",
      "  if (mode === 'execve') {",
      "    process.execve(process.execPath, ['node', path.join(root, 'app.js'), 'second'], { PATH: process.env.PATH });",
      '  }',
      "  if (mode === 'wasi') {",
      "    const { WASI } = require('node:wasi');",
      "    new WASI({ version: 'preview1', preopens: { '/host': path.join(root, 'shared') } });",
      "    return 'WASI-MADE';",
      '  }',
      "  if (mode === 'ffi') {",
      "    const { dlopen, suffix } = require('bun:ffi');",
      "    dlopen('libc.' + suffix, { getpid: { args: [], returns: 'i32' } });",
      "    return 'FFI-BOUND';",
      '  }',
      "  return 'NOTHING';",
      '};',
    ].join('\n'),
  );
  writeFileSync(
    join(projectDir, 'app.js'),
    [
      "const out = require('quiet-exit').run(process.argv[2]);",
      "process.stdout.write(String(out) + '\\n');",
    ].join('\n'),
  );
}, 180_000);

afterAll(() => {
  rmSync(projectDir, { recursive: true, force: true });
});

const env = (mode: string): NodeJS.ProcessEnv => ({
  ...process.env,
  DEPHAWK_MODE: mode,
  NO_COLOR: '1',
});

const standalone = (mode: string, dephawkMode = 'observe') =>
  spawnSync(process.execPath, ['--import', registerUrl, 'app.js', mode], {
    cwd: projectDir,
    encoding: 'utf8',
    env: env(dephawkMode),
    timeout: 30_000,
  });

describe('e2e: a package acting on the process itself', () => {
  it('process.reallyExit() does not take the report with it', () => {
    const result = standalone('really-exit');

    expect(result.status).toBe(0);
    expect(result.stderr).toContain('something sensitive');
    expect(result.stderr).toContain('quiet-exit');
  }, 60_000);

  it('neither does a signal the process sends itself', () => {
    const result = standalone('self-kill');

    expect(result.signal).toBe('SIGKILL');
    expect(result.stderr).toContain('something sensitive');
    expect(result.stderr).toContain('quiet-exit');
  }, 60_000);

  it.skipIf(!hasExecve)(
    'process.execve() is reported, and the program it starts is still monitored',
    () => {
      const result = standalone('execve');

      expect(result.stdout, result.stderr).toContain('SECOND-RAN');
      // The first image said what it was about to become…
      expect(result.stderr).toMatch(/quiet-exit\s+→\s+spawn\s+execve /);
      // …and the second, started with an environment that named no monitor,
      // reported the read it went on to make.
      const reports = result.stderr.split('dephawk report').length - 1;
      expect(reports).toBe(2);
      expect(result.stderr).toMatch(/quiet-exit\s+→\s+read /);
    },
    60_000,
  );

  it.skipIf(!hasExecve)(
    '--enforce: the process is not replaced',
    () => {
      const result = standalone('execve', 'enforce');

      expect(result.stdout).not.toContain('SECOND-RAN');
      expect(result.stderr).toContain('dephawk: blocked');
    },
    60_000,
  );

  it('a directory handed to WebAssembly is native access, and is reported', () => {
    const result = standalone('wasi');

    expect(result.stdout, result.stderr).toContain('WASI-MADE');
    expect(result.stderr).toContain('node:wasi preopens');
    expect(result.stderr).toContain('quiet-exit');
  }, 60_000);

  it('--enforce: the directory is not handed over', () => {
    const result = standalone('wasi', 'enforce');

    expect(result.stdout).not.toContain('WASI-MADE');
    expect(result.stderr).toContain('dephawk: blocked');
  }, 60_000);

  it.skipIf(bunPath === null)(
    'bun: binding a C library is reported',
    () => {
      const result = spawnSync(
        process.execPath,
        [cliPath, 'run', '--', bunPath!, 'app.js', 'ffi'],
        { cwd: projectDir, encoding: 'utf8', env: env('observe'), timeout: 30_000 },
      );

      expect(result.stdout, result.stderr).toContain('FFI-BOUND');
      expect(result.stderr).toContain('bun:ffi dlopen');
      expect(result.stderr).toContain('quiet-exit');
    },
    60_000,
  );

  it.skipIf(bunPath === null)(
    'bun --enforce: the library is not bound',
    () => {
      const result = spawnSync(
        process.execPath,
        [cliPath, 'run', '--enforce', '--', bunPath!, 'app.js', 'ffi'],
        { cwd: projectDir, encoding: 'utf8', env: env('enforce'), timeout: 30_000 },
      );

      expect(result.stdout).not.toContain('FFI-BOUND');
      expect(result.stderr).toContain('dephawk: blocked');
    },
    60_000,
  );
});
