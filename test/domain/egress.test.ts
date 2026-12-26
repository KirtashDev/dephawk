import { describe, it, expect } from 'vitest';
import {
  bypassesUpstream,
  cleanHost,
  egressHostList,
  hostPattern,
  isLoopbackHost,
  judgeAddresses,
  judgeHost,
  parseAuthority,
  parseConnectList,
  proxyVariables,
  registryHosts,
  tunnelRequest,
  upstreamFrom,
  type EgressRules,
} from '../../src/domain/egress.js';

const rules = (hosts: string[], pins: Record<string, string> = {}): EgressRules => ({
  hosts,
  pins,
});

describe('cleanHost', () => {
  it('compares hosts the way the rules write them', () => {
    expect(cleanHost('API.Example.COM')).toBe('api.example.com');
    expect(cleanHost('api.example.com.')).toBe('api.example.com');
    expect(cleanHost('[::1]')).toBe('::1');
    expect(cleanHost('93.184.216.34')).toBe('93.184.216.34');
  });

  it('refuses what is not a host, rather than guess at it', () => {
    for (const odd of [
      '',
      'a b',
      'a/b',
      'a\nb',
      'evil.test@good.test',
      'fe80::1%en0',
      '-x-',
    ]) {
      expect(cleanHost(odd)).toBeNull();
    }
  });
});

describe('parseAuthority', () => {
  it('reads host:port, with IPv6 in brackets', () => {
    expect(parseAuthority('example.com:443')).toEqual({ host: 'example.com', port: 443 });
    expect(parseAuthority('[2001:db8::1]:8443')).toEqual({
      host: '2001:db8::1',
      port: 8443,
    });
    expect(parseAuthority('example.com', 80)).toEqual({ host: 'example.com', port: 80 });
  });

  it('needs a port that is one', () => {
    expect(parseAuthority('example.com')).toBeNull();
    expect(parseAuthority('example.com:0')).toBeNull();
    expect(parseAuthority('example.com:70000')).toBeNull();
    expect(parseAuthority('example.com:https')).toBeNull();
    expect(parseAuthority('[::1')).toBeNull();
    expect(parseAuthority('evil.test/x:443')).toBeNull();
  });
});

describe('isLoopbackHost', () => {
  it('knows this machine by its own names', () => {
    for (const own of [
      'localhost',
      'app.localhost',
      '127.0.0.1',
      '127.8.9.1',
      '::1',
      '0.0.0.0',
      '::ffff:127.0.0.1',
    ]) {
      expect(isLoopbackHost(own)).toBe(true);
    }
  });

  it('and nothing else — not a private address, not a look-alike', () => {
    for (const other of [
      'example.com',
      '10.0.0.1',
      '169.254.169.254',
      'localhost.evil.test',
      '2130706433',
    ]) {
      expect(isLoopbackHost(other)).toBe(false);
    }
  });
});

describe('judgeHost', () => {
  it('allows what the patterns cover, as net.connect does', () => {
    const r = rules(['api.example.com', '*.cdn.example']);
    expect(judgeHost('api.example.com', r).allowed).toBe(true);
    expect(judgeHost('a.b.cdn.example', r).allowed).toBe(true);
    expect(judgeHost('cdn.example', r).allowed).toBe(true);
  });

  it('refuses everything else, and says the name', () => {
    const verdict = judgeHost('evil.test', rules(['api.example.com']));
    expect(verdict).toEqual({
      allowed: false,
      reason: 'evil.test is not among the hosts this run may reach',
    });
    expect(
      judgeHost('api.example.com.evil.test', rules(['api.example.com'])).allowed,
    ).toBe(false);
    expect(judgeHost('notapi.example.com', rules(['api.example.com'])).allowed).toBe(
      false,
    );
  });

  it('a pinned host is allowed, at its address', () => {
    expect(judgeHost('db.internal', rules([], { 'db.internal': '10.0.0.5' }))).toEqual({
      allowed: true,
      pin: '10.0.0.5',
    });
  });

  it('is not fooled by a name that is a property of every object', () => {
    expect(judgeHost('constructor', rules([])).allowed).toBe(false);
    expect(judgeHost('__proto__', rules([])).allowed).toBe(false);
  });
});

describe('judgeAddresses', () => {
  const r = rules(['api.example.com', '10.1.2.3']);

  it('a granted name at a public address is reached', () => {
    expect(judgeAddresses('api.example.com', ['93.184.216.34'], r).allowed).toBe(true);
  });

  it('a granted name that resolves inside the network is not', () => {
    for (const inside of [
      '127.0.0.1',
      '169.254.169.254',
      '10.0.0.9',
      '::1',
      '192.168.1.1',
    ]) {
      const verdict = judgeAddresses('api.example.com', [inside], r);
      expect(verdict.allowed).toBe(false);
      expect(verdict.allowed === false && verdict.reason).toContain(
        `resolves to ${inside}`,
      );
    }
  });

  it('one inside address among several is enough to refuse', () => {
    expect(
      judgeAddresses('api.example.com', ['93.184.216.34', '127.0.0.1'], r).allowed,
    ).toBe(false);
  });

  it('unless that address is itself listed', () => {
    expect(judgeAddresses('api.example.com', ['10.1.2.3'], r).allowed).toBe(true);
    expect(judgeAddresses('10.1.2.3', ['10.1.2.3'], r).allowed).toBe(true);
  });

  it('a name that resolved to nothing is not reached', () => {
    expect(judgeAddresses('api.example.com', [], r).allowed).toBe(false);
  });
});

describe('parseConnectList', () => {
  it('reads hosts, wildcards and pins', () => {
    const list = parseConnectList([
      'api.example.com',
      ' *.CDN.example ',
      'db.internal=10.0.0.5',
      '',
    ]);
    expect(list.hosts).toEqual(['api.example.com', '*.cdn.example']);
    expect({ ...list.pins }).toEqual({ 'db.internal': '10.0.0.5' });
    expect(list.bad).toEqual([]);
  });

  it('names what it could not read', () => {
    const list = parseConnectList(['http://x', 'a b', 'x=not-an-ip', '*.1.2.3.4', '*']);
    expect(list.hosts).toEqual([]);
    expect(list.bad).toEqual(['http://x', 'a b', 'x=not-an-ip', '*.1.2.3.4', '*']);
  });
});

describe('hostPattern', () => {
  it('is a host, or a wildcard over a name', () => {
    expect(hostPattern('Example.com')).toBe('example.com');
    expect(hostPattern('*.example.com')).toBe('*.example.com');
    expect(hostPattern('1.2.3.4')).toBe('1.2.3.4');
    expect(hostPattern('https://example.com')).toBeNull();
    expect(hostPattern('*')).toBeNull();
  });
});

describe('registryHosts', () => {
  it('always has the public registries', () => {
    expect(registryHosts({})).toEqual(['registry.npmjs.org', 'registry.yarnpkg.com']);
  });

  // The sandbox's list has no use for a registry on this machine; the list of
  // what the package manager may reach as the package manager does.
  it('leaves out a registry on this machine, unless asked to keep it', () => {
    const configs = [
      'registry=http://localhost:4873/',
      '@acme:registry=http://127.0.0.1:4874/',
    ];
    expect(registryHosts({ configs })).toEqual([
      'registry.npmjs.org',
      'registry.yarnpkg.com',
    ]);
    expect(registryHosts({ configs, loopback: true })).toEqual([
      'registry.npmjs.org',
      'registry.yarnpkg.com',
      'localhost',
      '127.0.0.1',
    ]);
  });

  it('adds the registry that is configured, wherever it is configured', () => {
    const hosts = registryHosts({
      env: {
        npm_config_registry: 'https://npm.corp.example/',
        'npm_config_@acme:registry': 'https://acme.example:8443/npm/',
        YARN_NPM_REGISTRY_SERVER: 'https://yarn.corp.example',
        UNRELATED: 'https://nope.example',
      },
      configs: [
        'registry=https://rc.example/\n@scope:registry = "https://scoped.example/"\n//rc.example/:_authToken=CANARY\n',
        'npmRegistryServer: "https://berry.example"\n',
      ],
    });
    expect(hosts).toEqual(
      expect.arrayContaining([
        'npm.corp.example',
        'acme.example',
        'yarn.corp.example',
        'rc.example',
        'scoped.example',
        'berry.example',
      ]),
    );
    expect(hosts).not.toContain('nope.example');
  });

  it('adds where the lockfile says packages come from', () => {
    const hosts = registryHosts({
      resolved: ['npm.pkg.github.com', undefined, 'github.com'],
    });
    expect(hosts).toEqual(
      expect.arrayContaining(['npm.pkg.github.com', 'github.com', 'codeload.github.com']),
    );
  });

  it('never a loopback registry: that is reachable without the proxy', () => {
    expect(
      registryHosts({ env: { npm_config_registry: 'http://localhost:4873/' } }),
    ).not.toContain('localhost');
  });
});

describe('proxyVariables', () => {
  it('points both spellings at the proxy and keeps loopback off it', () => {
    expect(proxyVariables('127.0.0.1:4000')).toEqual({
      HTTP_PROXY: 'http://127.0.0.1:4000',
      http_proxy: 'http://127.0.0.1:4000',
      HTTPS_PROXY: 'http://127.0.0.1:4000',
      https_proxy: 'http://127.0.0.1:4000',
      NO_PROXY: 'localhost,127.0.0.1,::1',
      no_proxy: 'localhost,127.0.0.1,::1',
    });
  });
});

describe('egressHostList', () => {
  it('carries every pattern and every pinned name', () => {
    expect(egressHostList(rules(['a.test', '*.b.test'], { 'c.test': '10.0.0.1' }))).toBe(
      'a.test,*.b.test,c.test',
    );
  });
});

describe('tunnelRequest', () => {
  it('is a CONNECT the proxy answers with the connection itself', () => {
    expect(tunnelRequest('example.com', 443)).toBe(
      'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\ndephawk-tunnel: 1\r\n\r\n',
    );
    expect(tunnelRequest('2001:db8::1', 80)).toContain('CONNECT [2001:db8::1]:80 ');
  });
});

describe('upstreamFrom', () => {
  it('is nothing when the environment names no proxy', () => {
    expect(upstreamFrom({})).toEqual({ kind: 'none' });
    expect(upstreamFrom({ HTTPS_PROXY: ' ' })).toEqual({ kind: 'none' });
  });

  it('reads an http proxy, its credentials and what bypasses it', () => {
    expect(
      upstreamFrom({
        HTTPS_PROXY: 'http://user:p%40ss@proxy.corp.example:3128/',
        NO_PROXY: '.internal.example, localhost',
      }),
    ).toEqual({
      kind: 'http',
      host: 'proxy.corp.example',
      port: 3128,
      credentials: 'user:p@ss',
      bypass: ['.internal.example', 'localhost'],
    });
    expect(upstreamFrom({ http_proxy: 'proxy.corp.example:8080' })).toMatchObject({
      kind: 'http',
      host: 'proxy.corp.example',
      port: 8080,
    });
  });

  it('says so when the proxy is of a kind it cannot go through', () => {
    expect(upstreamFrom({ ALL_PROXY: 'socks5://127.0.0.1:1080' })).toEqual({
      kind: 'unsupported',
      scheme: 'socks5',
    });
    expect(upstreamFrom({ HTTPS_PROXY: 'https://proxy.corp.example' })).toEqual({
      kind: 'unsupported',
      scheme: 'https',
    });
  });
});

describe('bypassesUpstream', () => {
  it('matches a host and everything under it', () => {
    expect(bypassesUpstream('a.internal.example', ['.internal.example'])).toBe(true);
    expect(bypassesUpstream('internal.example', ['internal.example'])).toBe(true);
    expect(bypassesUpstream('example.com', ['.internal.example'])).toBe(false);
    expect(bypassesUpstream('anything.test', ['*'])).toBe(true);
  });
});
