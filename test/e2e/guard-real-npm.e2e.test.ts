import { execFileSync, execSync, spawn } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const cliPath = resolve('dist/cli.js');

// `guard --enforce` against the npm that is really on this machine, with a
// registry that is not: a server on loopback that serves one package and
// writes down the credentials it is sent. The other installer tests use a
// stand-in for npm; this one is here because the stand-in does not send a
// token the way npm does — from a stream's internals, with nobody on the
// stack — and that is exactly where 0.17.1 and 0.17.2 stopped npm.
//
// The token is made up, and the only thing it is ever sent to is this server.
const TOKEN = 'npm_MadeUpForATest0123456789abcdefABCDEF';

const hasNpm = ((): boolean => {
  try {
    execFileSync('npm', ['--version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
})();

let base: string;
let server: Server;
let registry: string;
const sent: string[] = [];

function guard(
  cwd: string,
  flags: readonly string[],
): Promise<{ status: number | null; stderr: string }> {
  return new Promise((done) => {
    const child = spawn(
      process.execPath,
      [cliPath, 'guard', ...flags, 'npm', 'install'],
      {
        cwd,
        env: {
          PATH: process.env['PATH'] ?? '',
          HOME: join(base, 'home'),
          npm_config_cache: join(base, 'cache'),
          npm_config_update_notifier: 'false',
          npm_config_audit: 'false',
          npm_config_fund: 'false',
          NO_COLOR: '1',
        },
        stdio: ['ignore', 'ignore', 'pipe'],
      },
    );
    let stderr = '';
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    child.on('close', (status) => {
      done({ status, stderr });
    });
  });
}

function project(name: string): string {
  const cwd = join(base, name);
  mkdirSync(cwd, { recursive: true });
  writeFileSync(
    join(cwd, 'package.json'),
    JSON.stringify({ name, private: true, dependencies: { 'dephawk-tiny': '1.0.0' } }),
  );
  return cwd;
}

beforeAll(async () => {
  if (!hasNpm) {
    return;
  }
  if (!existsSync(cliPath)) {
    execSync('npm run build', { stdio: 'ignore' });
  }
  base = realpathSync(mkdtempSync(join(tmpdir(), 'dephawk-real-npm-')));

  // The one package this registry has.
  const source = join(base, 'dephawk-tiny');
  mkdirSync(source, { recursive: true });
  writeFileSync(
    join(source, 'package.json'),
    JSON.stringify({ name: 'dephawk-tiny', version: '1.0.0', main: 'index.js' }),
  );
  writeFileSync(join(source, 'index.js'), 'module.exports = 1;\n');
  execFileSync('npm', ['pack', '--silent', '--pack-destination', base], {
    cwd: source,
    stdio: 'ignore',
    env: { ...process.env, npm_config_cache: join(base, 'pack-cache') },
  });
  const tarball = readFileSync(join(base, 'dephawk-tiny-1.0.0.tgz'));

  server = createServer((request, response) => {
    sent.push(request.headers.authorization ?? '');
    if (request.url === '/dephawk-tiny') {
      response.setHeader('content-type', 'application/json');
      response.end(
        JSON.stringify({
          name: 'dephawk-tiny',
          'dist-tags': { latest: '1.0.0' },
          versions: {
            '1.0.0': {
              name: 'dephawk-tiny',
              version: '1.0.0',
              main: 'index.js',
              dist: { tarball: `${registry}dephawk-tiny/-/dephawk-tiny-1.0.0.tgz` },
            },
          },
        }),
      );
      return;
    }
    if (request.url === '/dephawk-tiny/-/dephawk-tiny-1.0.0.tgz') {
      response.setHeader('content-type', 'application/octet-stream');
      response.end(tarball);
      return;
    }
    response.statusCode = 404;
    response.end('{}');
  });
  await new Promise<void>((listening) => {
    server.listen(0, '127.0.0.1', listening);
  });
  const { port } = server.address() as AddressInfo;
  registry = `http://127.0.0.1:${String(port)}/`;

  // A home with what a real one has: a registry and the token for it.
  mkdirSync(join(base, 'home'), { recursive: true });
  writeFileSync(
    join(base, 'home', '.npmrc'),
    `registry=${registry}\n//127.0.0.1:${String(port)}/:_authToken=${TOKEN}\n`,
  );
});

afterAll(async () => {
  if (!hasNpm) {
    return;
  }
  await new Promise<void>((closed) => {
    server.close(() => {
      closed();
    });
  });
  rmSync(base, { recursive: true, force: true });
});

describe.skipIf(process.platform === 'win32' || !hasNpm)(
  'e2e: guard --enforce with the real npm and a registry on loopback',
  () => {
    it('installs with no policy written, npm’s own token sent to its own registry', async () => {
      sent.length = 0;
      const cwd = project('enforced');
      const result = await guard(cwd, ['--enforce', '--fail-on', 'blocked']);

      // The token did go: this is the flow under test, not a path around it.
      expect(sent).toContain(`Bearer ${TOKEN}`);
      expect(result.stderr).not.toContain('[blocked]');
      expect(existsSync(join(cwd, 'node_modules', 'dephawk-tiny', 'package.json'))).toBe(
        true,
      );
      expect(result.status).toBe(0);
      // And the token itself is in no line of the report.
      expect(result.stderr).not.toContain(TOKEN);
    }, 60_000);

    it('--strict-installer is how it was: npm stopped, nothing installed', async () => {
      const cwd = project('strict');
      const result = await guard(cwd, ['--enforce', '--strict-installer']);

      expect(result.stderr).toContain('[blocked]');
      expect(existsSync(join(cwd, 'node_modules', 'dephawk-tiny'))).toBe(false);
    }, 60_000);
  },
);
