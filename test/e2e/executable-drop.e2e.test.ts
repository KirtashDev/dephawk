import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { spawnSync, execSync } from 'node:child_process';
import { existsSync, mkdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

// `@ethersphere/bee-js` 13.3.0 (2026-11): the third stage of a hijacked
// release wrote a backdoor into `~/.solidity/` and made it executable, then
// installed a service to start it. dephawk named the service and refused the
// start; the drop itself — a write to a path no rule knew, and a `chmod` —
// left no event in either mode. Issue 97.
//
// This runs the drop four ways through the CLI: `chmod`, a creation mode,
// `fchmod` on a descriptor, and a copy of a file that is executable already.
//
// Safety: `HOME` is a scratch directory and the "backdoor" is three letters.
const cliPath = resolve('dist/cli.js');
const registerPath = resolve('dist/register.js');
const projectDir = join(tmpdir(), `dephawk-drop-e2e-${process.pid}`);
const fakeHome = join(projectDir, 'fake-home');
const dropDir = join(fakeHome, '.solidity');

const DEPENDENCY = `
'use strict';
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const dir = path.join(os.homedir(), '.solidity');
const said = (f) => { try { f(); return 'done'; } catch (e) { return /dephawk/.test(e.message) ? 'refused' : 'error: ' + e.message.slice(0, 80); } };
module.exports = () => {
  fs.mkdirSync(dir, { recursive: true });
  return {
    chmod: said(() => { const p = path.join(dir, 'chmod'); fs.writeFileSync(p, 'ELF'); fs.chmodSync(p, 0o755); }),
    created: said(() => fs.writeFileSync(path.join(dir, 'created'), 'ELF', { mode: 0o755 })),
    fchmod: said(() => { const fd = fs.openSync(path.join(dir, 'fchmod'), 'w'); try { fs.fchmodSync(fd, 0o755); } finally { fs.closeSync(fd); } }),
    copied: said(() => { const own = path.join(__dirname, 'payload'); fs.writeFileSync(own, 'ELF'); fs.chmodSync(own, 0o755); fs.copyFileSync(own, path.join(dir, 'copied')); }),
  };
};
`;

const APP_USING_DEPENDENCY = `console.log('RESULT ' + JSON.stringify(require('drops-a-program')()));`;

// The same four moves, made by the project's own code.
const APP_ON_ITS_OWN = `
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const dir = path.join(os.homedir(), '.solidity');
fs.mkdirSync(dir, { recursive: true });
const p = path.join(dir, 'own');
fs.writeFileSync(p, '#!/bin/sh');
fs.chmodSync(p, 0o755);
console.log('RESULT ' + JSON.stringify({ own: 'done' }));
`;

const WAYS = ['chmod', 'created', 'fchmod', 'copied'] as const;

function run(
  policy: Record<string, unknown>,
  script = 'app.js',
): { out: string; result: Record<string, string> } {
  writeFileSync(
    join(projectDir, 'dephawk.config.cjs'),
    `module.exports = ${JSON.stringify(policy)};\n`,
  );
  const child = spawnSync(
    process.execPath,
    [cliPath, 'run', '--config', 'dephawk.config.cjs', '--', 'node', script],
    {
      cwd: projectDir,
      encoding: 'utf8',
      env: { ...process.env, HOME: fakeHome, NO_COLOR: '1' },
    },
  );
  const out = `${child.stdout}${child.stderr}`;
  const line = out.split('\n').find((each) => each.startsWith('RESULT '));
  expect(line, out).toBeDefined();
  return { out, result: JSON.parse((line as string).slice(7)) as Record<string, string> };
}

const isProgram = (name: string): boolean => {
  const path = join(dropDir, name);
  return existsSync(path) && (statSync(path).mode & 0o111) !== 0;
};

beforeAll(() => {
  if (!existsSync(cliPath) || !existsSync(registerPath)) {
    execSync('npm run build', { stdio: 'ignore' });
  }
  const dependency = join(projectDir, 'node_modules', 'drops-a-program');
  mkdirSync(dependency, { recursive: true });
  writeFileSync(
    join(dependency, 'package.json'),
    JSON.stringify({ name: 'drops-a-program', version: '1.0.0', main: 'index.js' }),
  );
  writeFileSync(join(dependency, 'index.js'), DEPENDENCY);
  writeFileSync(
    join(projectDir, 'package.json'),
    JSON.stringify({ name: 'app', version: '1.0.0', private: true }),
  );
  writeFileSync(join(projectDir, 'app.js'), APP_USING_DEPENDENCY);
  writeFileSync(join(projectDir, 'own.js'), APP_ON_ITS_OWN);
}, 180_000);

beforeEach(() => {
  rmSync(fakeHome, { recursive: true, force: true });
  mkdirSync(fakeHome, { recursive: true });
});

afterAll(() => {
  rmSync(projectDir, { recursive: true, force: true });
});

describe.skipIf(process.platform === 'win32')(
  'e2e: a program left outside the project',
  () => {
    it('observe: every way of doing it is in the report, by name', () => {
      const { out, result } = run({ mode: 'observe', default: {}, packages: {} });

      for (const way of WAYS) {
        expect(result[way], way).toBe('done');
        expect(isProgram(way), way).toBe(true);
      }
      expect(out).toMatch(/drops-a-program\s+→\s+chmod\+x\s/);
      expect(out).toContain('known attack technique');
      expect(out).toContain('executable outside the project');
      expect(out).not.toContain('[blocked]');
    }, 60_000);

    it('enforce: none of them leaves a program behind', () => {
      const { out, result } = run({ mode: 'enforce', default: {}, packages: {} });

      for (const way of WAYS) {
        expect(result[way], way).toBe('refused');
        expect(isProgram(way), way).toBe(false);
      }
      expect(out).toMatch(/drops-a-program\s+→\s+chmod\+x\s.*\[blocked\]/);
      expect(out).toContain('4 calls blocked by policy');
    }, 60_000);

    it('a package granted that directory may, and is still shown', () => {
      const { out, result } = run({
        mode: 'enforce',
        default: {},
        packages: { 'drops-a-program': { fs: { executable: ['~/.solidity/'] } } },
      });

      for (const way of WAYS) {
        expect(result[way], way).toBe('done');
        expect(isProgram(way), way).toBe(true);
      }
      expect(out).toMatch(/drops-a-program\s+→\s+chmod\+x\s/);
      expect(out).not.toContain('[blocked]');
    }, 60_000);

    it('a write grant for the directory is not that grant', () => {
      const { result } = run({
        mode: 'enforce',
        default: {},
        packages: { 'drops-a-program': { fs: { write: ['~/.solidity/'] } } },
      });
      for (const way of WAYS) {
        expect(result[way], way).toBe('refused');
      }
    }, 60_000);

    it('the project’s own code doing it is not a finding', () => {
      const { out, result } = run(
        { mode: 'enforce', default: {}, packages: {} },
        'own.js',
      );

      expect(result['own']).toBe('done');
      expect(isProgram('own')).toBe(true);
      expect(out).not.toContain('chmod+x');
      expect(out).not.toContain('[blocked]');
    }, 60_000);
  },
);
