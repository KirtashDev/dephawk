import { afterEach, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  egressSummary,
  installRegistries,
  startEgress,
  type EgressRoute,
} from '../../src/composition/egress.js';

const routes: EgressRoute[] = [];
const directories: string[] = [];

afterEach(async () => {
  await Promise.all(routes.splice(0).map((route) => route.close()));
  for (const directory of directories.splice(0)) {
    rmSync(directory, { recursive: true, force: true });
  }
});

const rules = { hosts: ['api.example.test'], pins: { 'db.internal': '10.0.0.5' } };

describe('startEgress', () => {
  it('on macOS, points the run at a loopback port', async () => {
    const started = await startEgress({
      rules,
      env: {
        PATH: '/bin',
        NODE_OPTIONS: '--import file:///x/register.js --use-env-proxy',
        NODE_USE_ENV_PROXY: '1',
        npm_config_https_proxy: 'http://proxy.corp.test:3128',
      },
      platform: 'darwin',
      execPath: '/usr/bin/node',
      bridgePath: '/nowhere/egress-bridge.js',
    });
    expect(started.ok).toBe(true);
    if (!started.ok) return;
    routes.push(started.route);
    const { env, inner } = started.route;

    expect(inner).toEqual([]);
    expect(env['DEPHAWK_EGRESS']).toMatch(/^127\.0\.0\.1:\d+$/);
    expect(env['HTTPS_PROXY']).toBe(`http://${env['DEPHAWK_EGRESS'] ?? ''}`);
    expect(env['http_proxy']).toBe(env['HTTPS_PROXY']);
    expect(env['NO_PROXY']).toBe('localhost,127.0.0.1,::1');
    expect(env['DEPHAWK_EGRESS_HOSTS']).toBe('api.example.test,db.internal');
    // What would take a runtime, or npm, to a proxy behind dephawk's back.
    expect(env['NODE_USE_ENV_PROXY']).toBeUndefined();
    expect(env['npm_config_https_proxy']).toBeUndefined();
    expect(env['NODE_OPTIONS']).toBe('--import file:///x/register.js');
    expect(env['PATH']).toBe('/bin');
  });

  it('on Linux, listens on a socket and puts the bridge in front of the command', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'dephawk-egress-comp-'));
    directories.push(directory);
    const bridgePath = join(directory, 'egress-bridge.js');
    writeFileSync(bridgePath, '');

    const started = await startEgress({
      rules,
      env: { PATH: '/bin', NODE_OPTIONS: '--import file:///x/register.js --permission' },
      platform: 'linux',
      execPath: '/usr/bin/node',
      bridgePath,
    });
    expect(started.ok).toBe(true);
    if (!started.ok) return;
    routes.push(started.route);
    const { env, inner } = started.route;

    expect(inner.slice(0, 2)).toEqual(['/usr/bin/node', bridgePath]);
    expect(inner[2]).toMatch(/dephawk-egress-.*\/proxy\.sock$/);
    expect(inner[3]).toBe('--');
    // The bridge is dephawk's own: what watches or restricts a runtime is held
    // for the command, and the bridge is what knows the port.
    expect(env['NODE_OPTIONS']).toBeUndefined();
    expect(JSON.parse(env['DEPHAWK_BRIDGE_HELD'] ?? '{}')).toEqual({
      NODE_OPTIONS: '--import file:///x/register.js --permission',
    });
    expect(env['DEPHAWK_EGRESS']).toBeUndefined();
    expect(env['HTTPS_PROXY']).toBeUndefined();
    expect(env['DEPHAWK_EGRESS_HOSTS']).toBe('api.example.test,db.internal');
  });

  it('says so when the bridge is missing, and does not start', async () => {
    const started = await startEgress({
      rules,
      env: {},
      platform: 'linux',
      execPath: '/usr/bin/node',
      bridgePath: '/nowhere/egress-bridge.js',
    });

    expect(started).toEqual({
      ok: false,
      reason:
        '--sandbox: /nowhere/egress-bridge.js is missing from this install of dephawk',
    });
  });

  it('goes out through an http proxy the machine needs, and says so', async () => {
    const started = await startEgress({
      rules,
      env: { HTTPS_PROXY: 'http://proxy.corp.test:3128' },
      platform: 'darwin',
      execPath: '/usr/bin/node',
      bridgePath: '/nowhere',
    });
    expect(started.ok).toBe(true);
    if (!started.ok) return;
    routes.push(started.route);

    expect(started.route.notes).toEqual([
      'going out through your proxy at proxy.corp.test:3128',
    ]);
    // The run itself is pointed at dephawk's proxy, not at that one.
    expect(started.route.env['HTTPS_PROXY']).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);
  });

  it('refuses to start through a proxy it cannot speak to', async () => {
    const started = await startEgress({
      rules,
      env: { ALL_PROXY: 'socks5://127.0.0.1:1080' },
      platform: 'darwin',
      execPath: '/usr/bin/node',
      bridgePath: '/nowhere',
    });

    expect(started.ok).toBe(false);
    expect(!started.ok && started.reason).toContain('socks5');
    expect(!started.ok && started.reason).toContain('--sandbox-keep network');
  });
});

describe('installRegistries', () => {
  it('reads host names — and only host names — from the project and the home', () => {
    const directory = mkdtempSync(join(tmpdir(), 'dephawk-egress-reg-'));
    directories.push(directory);
    const home = join(directory, 'home');
    const cwd = join(directory, 'project');
    mkdirSync(home);
    mkdirSync(cwd);
    writeFileSync(
      join(home, '.npmrc'),
      '//npm.corp.test/:_authToken=CANARY-inert\n@acme:registry=https://npm.corp.test/\n',
    );
    writeFileSync(join(cwd, '.npmrc'), 'registry=https://mirror.example.test/npm/\n');
    writeFileSync(
      join(cwd, '.yarnrc.yml'),
      'npmRegistryServer: "https://berry.example.test"\n',
    );

    const hosts = installRegistries(cwd, { HOME: home }, [
      { name: 'left-pad', version: '1.3.0', host: 'registry.npmjs.org' },
      { name: '@acme/x', version: '1.0.0', host: 'npm.pkg.github.com' },
    ]);

    expect(hosts).toEqual([
      'registry.npmjs.org',
      'registry.yarnpkg.com',
      'mirror.example.test',
      'npm.corp.test',
      'berry.example.test',
      'npm.pkg.github.com',
    ]);
    expect(hosts.join(' ')).not.toContain('CANARY');
  });

  it('is the public registries where nothing is configured', () => {
    const directory = mkdtempSync(join(tmpdir(), 'dephawk-egress-reg-'));
    directories.push(directory);

    expect(installRegistries(directory, { HOME: directory }, [])).toEqual([
      'registry.npmjs.org',
      'registry.yarnpkg.com',
    ]);
  });
});

describe('egressSummary', () => {
  it('is nothing when nothing was asked for', () => {
    expect(egressSummary([])).toBe('');
  });

  it('names what was reached, what was refused and how to allow it', () => {
    const text = egressSummary([
      { host: 'registry.npmjs.org', port: 443, allowed: true, count: 12 },
      { host: 'registry.npmjs.org', port: 80, allowed: true, count: 1 },
      {
        host: 'evil.test',
        port: 443,
        allowed: false,
        reason: 'evil.test is not among the hosts this run may reach',
        count: 2,
      },
      {
        host: 'api.example.test',
        port: 443,
        allowed: true,
        reason: 'api.example.test:443 could not be reached (ECONNREFUSED)',
        count: 1,
      },
    ]);

    expect(text).toContain('reached registry.npmjs.org ×13');
    expect(text).toContain(
      'REFUSED evil.test:443 ×2: evil.test is not among the hosts this run may reach',
    );
    expect(text).toContain('api.example.test:443 could not be reached (ECONNREFUSED)');
    expect(text).toContain('--sandbox-connect <host>');
  });

  it('does not suggest granting anything when nothing was refused', () => {
    expect(
      egressSummary([{ host: 'registry.npmjs.org', port: 443, allowed: true, count: 1 }]),
    ).not.toContain('--sandbox-connect');
  });
});
