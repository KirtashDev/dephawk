import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { spawnSync, execSync } from 'node:child_process';
import { existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

// What the runtime finishes later, through the CLI. Found by running
// Playwright and Puppeteer under `--enforce`: a browser download unpacked
// through file streams was refused to the package that had been granted it,
// and a browser's temporary profile, deleted on close, ended the process.
// ADR 0025.
//
// Safety: `HOME` is a scratch directory and every "secret" is a fixture.
const cliPath = resolve('dist/cli.js');
const registerPath = resolve('dist/register.js');
const projectDir = join(tmpdir(), `dephawk-later-e2e-${process.pid}`);
const fakeHome = join(projectDir, 'fake-home');
const profile = join(projectDir, 'browser-profile');

const DEPENDENCY = `
'use strict';
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const home = os.homedir();
const said = (error) => (error ? (/dephawk/.test(error.message) ? 'refused' : 'error: ' + error.message.slice(0, 80)) : 'done');
const stream = (make) => new Promise((resolve) => {
  let made;
  try { made = make(); } catch (error) { return resolve(said(error)); }
  let failure = null;
  made.on('error', (error) => { failure = error; });
  made.on('close', () => resolve(said(failure)));
  if (typeof made.resume === 'function' && made.readable) { made.resume(); } else { made.end('#!/bin/sh\\n'); }
});
module.exports = async () => {
  fs.mkdirSync(path.join(home, 'tool'), { recursive: true });
  // A browser's profile, written by the browser: a directory nobody cares
  // about, holding files whose names are a password store's.
  const profile = process.env.LATER_PROFILE;
  return {
    read: await stream(() => fs.createReadStream(path.join(home, '.npmrc'))),
    program: await stream(() => fs.createWriteStream(path.join(home, 'tool', 'bin'), { mode: 0o755 })),
    fromClass: await stream(() => new fs.ReadStream(path.join(home, '.npmrc'))),
    profile: await new Promise((resolve) => fs.rm(profile, { recursive: true }, (error) => resolve(said(error)))),
    profileGone: !fs.existsSync(profile),
  };
};
`;

const APP = `require('finishes-later')().then((result) => console.log('RESULT ' + JSON.stringify(result)));`;

function run(policy: Record<string, unknown>): {
  out: string;
  status: number | null;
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
      env: { ...process.env, HOME: fakeHome, NO_COLOR: '1', LATER_PROFILE: profile },
    },
  );
  const out = `${child.stdout}${child.stderr}`;
  const line = out.split('\n').find((each) => each.startsWith('RESULT '));
  expect(line, out).toBeDefined();
  return {
    out,
    status: child.status,
    result: JSON.parse((line as string).slice(7)) as Record<string, unknown>,
  };
}

beforeAll(() => {
  if (!existsSync(cliPath) || !existsSync(registerPath)) {
    execSync('npm run build', { stdio: 'ignore' });
  }
  const dependency = join(projectDir, 'node_modules', 'finishes-later');
  mkdirSync(dependency, { recursive: true });
  writeFileSync(
    join(dependency, 'package.json'),
    JSON.stringify({ name: 'finishes-later', version: '1.0.0', main: 'index.js' }),
  );
  writeFileSync(join(dependency, 'index.js'), DEPENDENCY);
  writeFileSync(
    join(projectDir, 'package.json'),
    JSON.stringify({ name: 'app', version: '1.0.0', private: true }),
  );
  writeFileSync(join(projectDir, 'app.js'), APP);
}, 180_000);

beforeEach(() => {
  rmSync(fakeHome, { recursive: true, force: true });
  mkdirSync(fakeHome, { recursive: true });
  writeFileSync(join(fakeHome, '.npmrc'), 'inert-fixture\n');
  rmSync(profile, { recursive: true, force: true });
  mkdirSync(join(profile, 'Default'), { recursive: true });
  writeFileSync(join(profile, 'Default', 'Login Data'), 'inert');
  writeFileSync(join(profile, 'Local State'), 'inert');
});

afterAll(() => {
  rmSync(projectDir, { recursive: true, force: true });
});

describe.skipIf(process.platform === 'win32')(
  'e2e: what the runtime finishes later is its caller’s',
  () => {
    it('observe: every row names the package, once', () => {
      const { out, result, status } = run({ mode: 'observe', default: {}, packages: {} });

      expect(result).toEqual({
        read: 'done',
        program: 'done',
        fromClass: 'done',
        profile: 'done',
        profileGone: true,
      });
      expect(status).toBe(0);
      expect(out).toMatch(/finishes-later\s+→\s+read\s/);
      expect(out).toMatch(/finishes-later\s+→\s+chmod\+x\s/);
      expect(out).not.toContain('(unattributed)');
    }, 60_000);

    it('enforce: a package granted the files gets them through a stream', () => {
      const { out, result, status } = run({
        mode: 'enforce',
        default: {},
        packages: {
          'finishes-later': { fs: { read: ['~/.npmrc'], executable: ['~/tool/'] } },
        },
      });

      expect(result).toEqual({
        read: 'done',
        program: 'done',
        fromClass: 'done',
        profile: 'done',
        profileGone: true,
      });
      expect(status).toBe(0);
      expect(out).not.toContain('[blocked]');
      expect(out).not.toContain('(unattributed)');
    }, 60_000);

    it('enforce: a package granted nothing is refused by name, and the delete still works', () => {
      const { out, result, status } = run({ mode: 'enforce', default: {}, packages: {} });

      expect(result).toEqual({
        read: 'refused',
        program: 'refused',
        fromClass: 'refused',
        // Its own temporary directory, whatever the files in it are called.
        profile: 'done',
        profileGone: true,
      });
      // Refused where it was called: the process is not ended from inside
      // the runtime.
      expect(status).toBe(0);
      expect(out).toMatch(/finishes-later\s+→\s+read\s.*\[blocked\]/);
      expect(out).toMatch(/finishes-later\s+→\s+chmod\+x\s.*\[blocked\]/);
      expect(out).not.toContain('(unattributed)');
      expect(existsSync(join(fakeHome, 'tool', 'bin'))).toBe(false);
    }, 60_000);
  },
);
