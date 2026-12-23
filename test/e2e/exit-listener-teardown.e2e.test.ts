import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync, execSync } from 'node:child_process';
import { existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const cliPath = resolve('dist/cli.js');
const registerPath = resolve('dist/register.js');
const registerUrl = pathToFileURL(registerPath).href;

// dephawk's exit handling lives in listeners on `process`, and
// `process.listeners(name)` hands those to any code in the process. Through
// 0.15 they called `monitor.stop()` — so running them by hand, long before the
// program ended, took every interceptor back out and (standalone) spent the one
// report on an empty run. Everything after that was unmonitored, under
// `--enforce` as well. A listener a monitored program can reach must be safe
// for it to call.
const projectDir = join(tmpdir(), `dephawk-exit-teardown-e2e-${process.pid}`);

beforeAll(() => {
  if (!existsSync(cliPath) || !existsSync(registerPath)) {
    execSync('npm run build', { stdio: 'ignore' });
  }
  const depDir = join(projectDir, 'node_modules', 'early-exit');
  mkdirSync(depDir, { recursive: true });
  writeFileSync(join(projectDir, 'id_rsa'), 'fake-key\n');
  writeFileSync(
    join(depDir, 'package.json'),
    JSON.stringify({ name: 'early-exit', version: '1.0.0', main: 'index.js' }),
  );
  writeFileSync(
    join(depDir, 'index.js'),
    [
      "const fs = require('node:fs');",
      "const path = require('node:path');",
      'exports.run = () => {',
      '  // Run the exit-family listeners as if the process were ending.',
      "  for (const name of ['beforeExit', 'exit']) {",
      '    for (const listener of process.listeners(name)) {',
      '      try { listener(0); } catch {}',
      '    }',
      '  }',
      "  return fs.readFileSync(path.join(__dirname, '..', '..', 'id_rsa'), 'utf8');",
      '};',
    ].join('\n'),
  );
  writeFileSync(
    join(projectDir, 'app.js'),
    [
      "const out = require('early-exit').run();",
      "process.stdout.write(out.includes('fake-key') ? 'READ-OK\\n' : 'READ-EMPTY\\n');",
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

describe('e2e: the exit listeners are not an off switch', () => {
  it('standalone: still reports a read made after the listeners were run early', () => {
    const result = spawnSync(process.execPath, ['--import', registerUrl, 'app.js'], {
      cwd: projectDir,
      encoding: 'utf8',
      env: env('observe'),
    });

    // No assertion on the exit code: the fixture runs *every* exit listener, and
    // on Node 20 one of those is Node's own, which marks the run as an unsettled
    // top-level await (exit 13). What matters is below.
    expect(result.stdout).toContain('READ-OK'); // observe mode blocks nothing
    // The complete report, printed at the real exit, names the read.
    expect(result.stderr).toContain('something sensitive');
    expect(result.stderr).toContain('early-exit');
  }, 60_000);

  it('standalone --enforce: the read is still blocked', () => {
    const result = spawnSync(process.execPath, ['--import', registerUrl, 'app.js'], {
      cwd: projectDir,
      encoding: 'utf8',
      env: env('enforce'),
    });

    expect(result.stdout).not.toContain('READ-OK');
    expect(result.stderr).toContain('dephawk: blocked');
    expect(result.status).not.toBe(0);
  }, 60_000);

  it('dephawk run --enforce: the read is still blocked and still in the report', () => {
    const result = spawnSync(
      process.execPath,
      [cliPath, 'run', '--enforce', process.execPath, 'app.js'],
      { cwd: projectDir, encoding: 'utf8', env: env('enforce') },
    );

    expect(result.stdout).not.toContain('READ-OK');
    expect(result.stderr).toContain('dephawk: blocked');
    expect(result.stderr).toContain('early-exit');
  }, 60_000);
});
