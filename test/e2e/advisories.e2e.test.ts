import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { execFile, execSync } from 'node:child_process';
import { existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const cliPath = resolve('dist/cli.js');

// `dephawk guard --advisories`, end to end, against a stand-in for osv.dev on
// loopback. Nothing here leaves the machine, and the "malware" is a name.
const projectDir = join(tmpdir(), `dephawk-advisories-e2e-${process.pid}`);
const marker = join(projectDir, 'ran.txt');
/** While this file exists the feed is down: how a test takes it down mid-run. */
const downFile = join(tmpdir(), `dephawk-advisories-e2e-${process.pid}.down`);

const KNOWN_BAD: Record<string, string> = {
  'totally-not-a-stealer@6.6.6': 'MAL-2099-0001',
  'arrives-later@1.0.0': 'MAL-2099-0002',
};

let server: Server;
let endpoint = '';
/** Every package name the feed was asked about, across the test. */
let asked: string[] = [];
let down = false;

function lock(packages: Record<string, { version: string; resolved?: string }>): string {
  return JSON.stringify({
    name: 'app',
    lockfileVersion: 3,
    packages: {
      '': { name: 'app', version: '1.0.0' },
      ...Object.fromEntries(
        Object.entries(packages).map(([name, entry]) => [`node_modules/${name}`, entry]),
      ),
    },
  });
}

function guard(
  flags: readonly string[],
  script: string,
): Promise<{ status: number; stderr: string }> {
  return new Promise((done) => {
    execFile(
      process.execPath,
      [cliPath, 'guard', ...flags, '--', process.execPath, '-e', script],
      { cwd: projectDir, encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } },
      (error, _stdout, stderr) => {
        const code = error === null ? 0 : typeof error.code === 'number' ? error.code : 1;
        done({ status: code, stderr });
      },
    );
  });
}

const touch = `require('node:fs').writeFileSync(${JSON.stringify(marker)}, 'ran')`;

beforeAll(async () => {
  if (!existsSync(cliPath)) {
    execSync('npm run build', { stdio: 'ignore' });
  }
  mkdirSync(projectDir, { recursive: true });

  server = createServer((request, response) => {
    if (down || existsSync(downFile)) {
      response.writeHead(503).end();
      return;
    }
    let body = '';
    request.on('data', (chunk: Buffer) => (body += chunk.toString()));
    request.on('end', () => {
      response.setHeader('content-type', 'application/json');
      if (request.url === '/v1/querybatch') {
        const { queries } = JSON.parse(body) as {
          queries: { package: { name: string }; version: string }[];
        };
        asked.push(...queries.map((query) => query.package.name));
        response.end(
          JSON.stringify({
            results: queries.map((query) => {
              const id = KNOWN_BAD[`${query.package.name}@${query.version}`];
              return id === undefined
                ? {}
                : { vulns: [{ id, modified: '2099-01-01T00:00:00Z' }] };
            }),
          }),
        );
        return;
      }
      response.end(JSON.stringify({ summary: 'Malicious code in the package (npm)' }));
    });
  });
  await new Promise<void>((ready) => server.listen(0, '127.0.0.1', ready));
  endpoint = `http://127.0.0.1:${String((server.address() as AddressInfo).port)}`;
});

afterAll(async () => {
  await new Promise((closed) => server.close(closed));
  rmSync(projectDir, { recursive: true, force: true });
});

beforeEach(() => {
  asked = [];
  down = false;
  rmSync(downFile, { force: true });
  rmSync(marker, { force: true });
  rmSync(join(projectDir, 'package-lock.json'), { force: true });
});

describe('e2e: dephawk guard --advisories', () => {
  it('does not run the install when the lockfile names known malware', async () => {
    writeFileSync(
      join(projectDir, 'package-lock.json'),
      lock({
        'left-pad': { version: '1.3.0' },
        'totally-not-a-stealer': { version: '6.6.6' },
      }),
    );

    const { status, stderr } = await guard(['--advisories-url', endpoint], touch);

    expect(status).toBe(3);
    expect(existsSync(marker)).toBe(false);
    expect(stderr).toContain('not running it');
    expect(stderr).toContain('totally-not-a-stealer@6.6.6');
    expect(stderr).toContain('MAL-2099-0001');
    expect(stderr).toContain('Malicious code in the package');
    expect(stderr).not.toContain('left-pad');
  }, 60_000);

  it('runs it when nothing is listed, and says how many were checked', async () => {
    writeFileSync(
      join(projectDir, 'package-lock.json'),
      lock({ 'left-pad': { version: '1.3.0' }, 'is-odd': { version: '3.0.1' } }),
    );

    const { status, stderr } = await guard(['--advisories-url', endpoint], touch);

    expect(status).toBe(0);
    expect(existsSync(marker)).toBe(true);
    expect(stderr).toContain('2 packages checked');
    expect(stderr).toContain('none listed');
  }, 60_000);

  it('asks nothing at all unless asked to', async () => {
    writeFileSync(
      join(projectDir, 'package-lock.json'),
      lock({ 'totally-not-a-stealer': { version: '6.6.6' } }),
    );

    const { status } = await guard([], touch);

    expect(status).toBe(0);
    expect(asked).toEqual([]);
  }, 60_000);

  it('never sends a private package’s name', async () => {
    writeFileSync(
      join(projectDir, 'package-lock.json'),
      lock({
        'left-pad': { version: '1.3.0' },
        '@acme/billing': { version: '2.0.0' },
        'corp-internal': {
          version: '1.0.0',
          resolved:
            'https://npm.corp.example.test/corp-internal/-/corp-internal-1.0.0.tgz',
        },
      }),
    );

    const { status, stderr } = await guard(
      ['--advisories-url', endpoint, '--advisories-private', '@acme'],
      touch,
    );

    expect(status).toBe(0);
    expect(asked).toEqual(['left-pad']);
    expect(stderr).toContain('2 private, not sent');
  }, 60_000);

  it('catches what the install itself added to the lockfile', async () => {
    writeFileSync(
      join(projectDir, 'package-lock.json'),
      lock({ 'left-pad': { version: '1.3.0' } }),
    );
    const install = `require('node:fs').writeFileSync('package-lock.json', ${JSON.stringify(
      lock({ 'left-pad': { version: '1.3.0' }, 'arrives-later': { version: '1.0.0' } }),
    )})`;

    const { status, stderr } = await guard(['--advisories-url', endpoint], install);

    expect(status).toBe(3);
    expect(stderr).toContain('this install added a package published as malware');
    expect(stderr).toContain('arrives-later@1.0.0');
    expect(stderr).toContain('is on disk now');
  }, 60_000);

  it('goes on, and says so, when the feed cannot be asked', async () => {
    down = true;
    writeFileSync(
      join(projectDir, 'package-lock.json'),
      lock({ 'totally-not-a-stealer': { version: '6.6.6' } }),
    );

    const { status, stderr } = await guard(['--advisories-url', endpoint], touch);

    expect(status).toBe(0);
    expect(existsSync(marker)).toBe(true);
    expect(stderr).toContain('could not be asked');
    expect(stderr).toContain('going on without it');
  }, 60_000);

  it('stops instead under --advisories=strict', async () => {
    down = true;
    writeFileSync(
      join(projectDir, 'package-lock.json'),
      lock({ 'left-pad': { version: '1.3.0' } }),
    );

    const { status, stderr } = await guard(
      ['--advisories=strict', '--advisories-url', endpoint],
      touch,
    );

    expect(status).toBe(3);
    expect(existsSync(marker)).toBe(false);
    expect(stderr).toContain('--advisories=strict says not to go on');
  }, 60_000);

  it('does not call a lockfile it could not read clean', async () => {
    // Cut off mid-write: there, and saying nothing.
    writeFileSync(
      join(projectDir, 'package-lock.json'),
      lock({ 'totally-not-a-stealer': { version: '6.6.6' } }).slice(0, 60),
    );

    const loose = await guard(['--advisories-url', endpoint], touch);
    expect(loose.status).toBe(0);
    expect(loose.stderr).toContain('could not be read as a lockfile');
    expect(loose.stderr).toContain('NOTHING in it was checked');
    expect(loose.stderr).not.toContain('none listed');

    rmSync(marker, { force: true });
    const strict = await guard(
      ['--advisories=strict', '--advisories-url', endpoint],
      touch,
    );
    expect(strict.status).toBe(3);
    expect(existsSync(marker)).toBe(false);
  }, 60_000);

  it('reads a lockfile saved with a byte-order mark', async () => {
    writeFileSync(
      join(projectDir, 'package-lock.json'),
      `\uFEFF${lock({ 'totally-not-a-stealer': { version: '6.6.6' } })}`,
    );

    const { status, stderr } = await guard(['--advisories-url', endpoint], touch);

    expect(status).toBe(3);
    expect(existsSync(marker)).toBe(false);
    expect(stderr).toContain('totally-not-a-stealer@6.6.6');
  }, 60_000);

  it('under strict, fails when what the install added could not be looked up', async () => {
    writeFileSync(
      join(projectDir, 'package-lock.json'),
      lock({ 'left-pad': { version: '1.3.0' } }),
    );
    // The feed answers before the install and is gone after it.
    const install = `
      require('node:fs').writeFileSync('package-lock.json', ${JSON.stringify(
        lock({ 'left-pad': { version: '1.3.0' }, 'arrives-later': { version: '1.0.0' } }),
      )});
      require('node:fs').writeFileSync(${JSON.stringify(downFile)}, '1');
    `;

    const { status, stderr } = await guard(
      ['--advisories=strict', '--advisories-url', endpoint],
      install,
    );

    expect(stderr).toContain('could not be asked');
    expect(status).toBe(3);
  }, 60_000);

  it('never sends a name the registry settings call private, though the lockfile is silent', async () => {
    // pnpm writes no host beside a package: only the settings say.
    writeFileSync(
      join(projectDir, 'pnpm-lock.yaml'),
      "lockfileVersion: '9.0'\n\npackages:\n\n  '@acme/billing@2.0.0':\n    resolution: {integrity: sha512-x}\n\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-y}\n",
    );
    writeFileSync(
      join(projectDir, '.npmrc'),
      '@acme:registry=https://npm.corp.example.test/\n',
    );
    try {
      const { status, stderr } = await guard(['--advisories-url', endpoint], touch);

      expect(status).toBe(0);
      expect(asked).toEqual(['left-pad']);
      expect(stderr).toContain('1 private, not sent');
    } finally {
      rmSync(join(projectDir, 'pnpm-lock.yaml'), { force: true });
      rmSync(join(projectDir, '.npmrc'), { force: true });
    }
  }, 60_000);

  it('with no lockfile, says the check comes after', async () => {
    const { status, stderr } = await guard(['--advisories-url', endpoint], touch);

    expect(status).toBe(0);
    expect(stderr).toContain('no lockfile here to check first');
  }, 60_000);
});
