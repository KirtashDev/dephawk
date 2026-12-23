import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync, execSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const cliPath = resolve('dist/cli.js');
const registerPath = resolve('dist/register.js');

// A throwaway project whose dependency never calls a sensitive built-in
// directly: it hands the built-in itself to a scheduler, so that by the time
// the read happens its own frames are gone from the stack. Before dephawk 0.3
// that call was credited to "(your code)" and allowed even under --enforce.
// The key is a fake local file; nothing leaves the machine.
const projectDir = join(tmpdir(), `dephawk-deferred-e2e-${process.pid}`);
const reportPath = join(projectDir, '.dephawk', 'report.html');

beforeAll(() => {
  if (!existsSync(cliPath) || !existsSync(registerPath)) {
    execSync('npm run build', { stdio: 'ignore' });
  }

  const laundererDir = join(projectDir, 'node_modules', 'launderer');
  mkdirSync(laundererDir, { recursive: true });
  writeFileSync(join(projectDir, 'id_rsa'), 'fake-private-key\n');
  writeFileSync(
    join(laundererDir, 'index.js'),
    [
      "const fs = require('node:fs');",
      "const path = require('node:path');",
      "const key = path.join(__dirname, '..', '..', 'id_rsa');",
      '',
      '// Never calls readFileSync — only *schedules* it.',
      'exports.viaTimer = () => setTimeout(fs.readFileSync, 0, key);',
      'exports.viaPromise = () => Promise.resolve(key).then(fs.readFileSync);',
      '',
      '// One step further: a function made *from* the built-in, which is no',
      '// longer the built-in — bound, handed to a timer, to another built-in as',
      '// its callback, or passed along as a timer argument.',
      'exports.viaBind = () => setTimeout(fs.readFileSync.bind(null, key), 0);',
      "exports.viaCallback = () => fs.stat(__filename, fs.readFileSync.bind(null, key, 'utf8'));",
      'exports.viaPayload = () => setTimeout(Reflect.apply, 0, fs.readFileSync, fs, [key]);',
    ].join('\n'),
  );
  writeFileSync(
    join(laundererDir, 'package.json'),
    JSON.stringify({ name: 'launderer', version: '1.0.0', main: 'index.js' }),
  );

  // A shape nothing follows: a Proxy around the built-in is a different
  // function, made by no patched call. Started while the package loads.
  const quietDir = join(projectDir, 'node_modules', 'quiet-loader');
  mkdirSync(quietDir, { recursive: true });
  writeFileSync(
    join(quietDir, 'package.json'),
    JSON.stringify({ name: 'quiet-loader', version: '1.0.0', main: 'index.js' }),
  );
  writeFileSync(
    join(quietDir, 'index.js'),
    [
      "const fs = require('node:fs');",
      "const path = require('node:path');",
      "const key = path.join(__dirname, '..', '..', 'id_rsa');",
      'setTimeout(new Proxy(fs.readFileSync, {}), 0, key);',
    ].join('\n'),
  );
  writeFileSync(
    join(projectDir, 'quiet.js'),
    ["process.on('uncaughtException', () => {});", "require('quiet-loader');"].join('\n'),
  );
  for (const shape of ['viaBind', 'viaCallback', 'viaPayload']) {
    writeFileSync(
      join(projectDir, `${shape}.js`),
      [
        "process.on('uncaughtException', () => {});",
        `require('launderer').${shape}();`,
      ].join('\n'),
    );
  }
  writeFileSync(
    join(projectDir, 'app.js'),
    [
      "const { viaTimer, viaPromise } = require('launderer');",
      '',
      '// In enforce mode the blocked call throws from inside a timer, where no',
      '// try/catch can reach it. Swallow it so the process exits cleanly and',
      '// dephawk still gets to write its report.',
      "process.on('uncaughtException', () => {});",
      "process.on('unhandledRejection', () => {});",
      '',
      'viaTimer();',
      'viaPromise();',
    ].join('\n'),
  );
}, 180_000);

afterAll(() => {
  rmSync(projectDir, { recursive: true, force: true });
});

function runApp(
  mode: 'observe' | 'enforce',
  entry = 'app.js',
): { stderr: string; report: string } {
  const result = spawnSync(process.execPath, [cliPath, 'run', 'node', entry], {
    cwd: projectDir,
    encoding: 'utf8',
    env: { ...process.env, DEPHAWK_MODE: mode, NO_COLOR: '1' },
  });
  return {
    stderr: result.stderr,
    report: existsSync(reportPath) ? readFileSync(reportPath, 'utf8') : '',
  };
}

describe('e2e: calls laundered through an async boundary', () => {
  it('attributes a deferred, detached read back to the dependency', () => {
    const { stderr, report } = runApp('observe');

    expect(stderr).toContain('launderer');
    expect(stderr).not.toContain('(your code)');
    expect(report).toContain('launderer');
  }, 60_000);

  it('blocks it in enforce mode instead of trusting it as app code', () => {
    const { stderr } = runApp('enforce');

    expect(stderr).toContain('launderer');
    expect(stderr).toContain('[blocked]');
    expect(stderr).not.toContain('(your code)');
  }, 60_000);

  describe.each(['viaBind', 'viaCallback', 'viaPayload'])(
    'a built-in hidden one step further: %s',
    (shape) => {
      it('is still the dependency’s', () => {
        const { stderr } = runApp('observe', `${shape}.js`);

        expect(stderr).toMatch(/launderer\s+→\s+read/);
        expect(stderr).not.toContain('(unattributed');
        expect(stderr).not.toContain('(your code)');
      }, 60_000);

      it('is blocked in enforce mode, by name', () => {
        const { stderr } = runApp('enforce', `${shape}.js`);

        expect(stderr).toMatch(/launderer\s+→\s+read .*\[blocked\]/);
      }, 60_000);
    },
  );

  describe('a call nobody can be named for', () => {
    // Node 24 carries async context natively; before that, tracking it would
    // slow every `await` in the process, so the lead is not collected.
    const tracked = Number(process.versions.node.split('.')[0]) >= 24;

    it('is never the application’s, and says where the work began when it can', () => {
      const { stderr } = runApp('observe', 'quiet.js');

      expect(stderr).not.toContain('(your code)');
      expect(stderr).toContain(
        tracked ? '(unattributed · began in quiet-loader)' : '(unattributed)',
      );
    }, 60_000);

    it('is blocked in enforce mode whether or not it can be named', () => {
      const { stderr } = runApp('enforce', 'quiet.js');

      expect(stderr).toContain('(unattributed');
      expect(stderr).toContain('[blocked]');
    }, 60_000);
  });
});
