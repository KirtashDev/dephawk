import { describe, it, expect } from 'vitest';
import { planSandbox, type SandboxInputs } from '../../src/domain/os-sandbox.js';
import type { Policy } from '../../src/domain/policy.js';

const policy = (
  packages: Policy['packages'] = {},
  fallback: Policy['default'] = {},
): Policy => ({
  mode: 'enforce',
  default: fallback,
  packages,
});

const inputs = (over: Partial<SandboxInputs> = {}): SandboxInputs => ({
  policy: policy(),
  platform: 'darwin',
  home: '/Users/me',
  cwd: '/Users/me/app',
  temp: ['/private/tmp'],
  ...over,
});

describe('planSandbox — secrets', () => {
  it('hides every credential store when no package is granted one', () => {
    const plan = planSandbox(inputs());

    expect(plan.hidden).toContain('/Users/me/.ssh');
    expect(plan.hidden).toContain('/Users/me/.aws');
    expect(plan.hidden).toContain('/Users/me/.npmrc');
    expect(plan.hidden).toContain('/Users/me/Library/Keychains');
    expect(plan.keychain).toBe(true);
    expect(plan.leftOpen).toEqual([]);
  });

  it('leaves a store open when a package is granted it, and says which', () => {
    const plan = planSandbox(
      inputs({ policy: policy({ 'aws-sdk': { fs: { read: ['/Users/me/.aws/'] } } }) }),
    );

    expect(plan.hidden).not.toContain('/Users/me/.aws');
    expect(plan.hidden).toContain('/Users/me/.ssh');
    expect(plan.leftOpen).toContainEqual({
      what: '/Users/me/.aws',
      because: 'aws-sdk is granted it',
    });
  });

  it('opens only the file a grant names inside a store, not the store', () => {
    const plan = planSandbox(
      inputs({
        policy: policy({ git: { fs: { read: ['/Users/me/.ssh/known_hosts'] } } }),
      }),
    );

    // The keys beside it are as hidden as they were.
    expect(plan.hidden).toContain('/Users/me/.ssh');
    expect(plan.revealed).toEqual(['/Users/me/.ssh/known_hosts']);
    expect(plan.leftOpen).toEqual([
      { what: '/Users/me/.ssh/known_hosts', because: 'git is granted it' },
    ]);
  });

  it('a grant for the start of a name opens that name, and says it is less than asked', () => {
    const plan = planSandbox(
      inputs({ policy: policy({ aws: { fs: { read: ['/Users/me/.aws/conf*'] } } }) }),
    );

    expect(plan.hidden).toContain('/Users/me/.aws');
    expect(plan.revealed).toEqual(['/Users/me/.aws/conf']);
    expect(plan.narrowed).toHaveLength(1);
    expect(plan.narrowed[0]?.what).toBe('/Users/me/.aws/conf*');
  });

  it('leaves a store open for a grant that covers it from above', () => {
    const plan = planSandbox(
      inputs({ policy: policy({}, { fs: { read: ['/Users/me/*'] } }) }),
    );

    expect(plan.hidden.filter((path) => path.startsWith('/Users/me/'))).toEqual([]);
    expect(plan.leftOpen[0]?.because).toBe('every package is granted it');
  });

  it('is not opened by a grant that merely starts the same way', () => {
    const plan = planSandbox(
      inputs({ policy: policy({ x: { fs: { read: ['/Users/me/.sshfs-mounts/'] } } }) }),
    );
    expect(plan.hidden).toContain('/Users/me/.ssh');
  });

  it('leaves open what --sandbox-read names', () => {
    const plan = planSandbox(
      inputs({ readable: ['/Users/me/.npmrc', '/Users/me/.aws/config'] }),
    );

    expect(plan.hidden).not.toContain('/Users/me/.npmrc');
    expect(plan.leftOpen).toContainEqual({
      what: '/Users/me/.npmrc',
      because: '--sandbox-read',
    });
    // One file inside a store: that file, and the store stays hidden.
    expect(plan.hidden).toContain('/Users/me/.aws');
    expect(plan.revealed).toEqual(['/Users/me/.aws/config']);
    expect(plan.leftOpen).toContainEqual({
      what: '/Users/me/.aws/config',
      because: '--sandbox-read',
    });
  });

  it('stops refusing the keychain service only when the keychain itself is opened', () => {
    const plan = planSandbox(inputs({ readable: ['/Users/me/Library/Keychains'] }));
    expect(plan.keychain).toBe(false);
    expect(planSandbox(inputs({ platform: 'linux' })).keychain).toBe(false);
  });

  it('hides the agents that would sign on the user’s behalf', () => {
    const mac = planSandbox(
      inputs({ env: { SSH_AUTH_SOCK: '/private/tmp/launchd.x/Listeners' } }),
    );
    expect(mac.hidden).toContain('/private/tmp/launchd.x/Listeners');
    expect(mac.hidden).toContain('/var/run/docker.sock');

    const linux = planSandbox(inputs({ platform: 'linux', home: '/home/me', uid: 1000 }));
    expect(linux.hidden).toContain('/run/user/1000/keyring');
    expect(linux.hidden).toContain('/run/user/1000/gnupg');
    expect(linux.hidden).toContain('/run/user/1000/bus');
  });
});

describe('planSandbox — more to hide', () => {
  it('hides a whole directory, and keeps readable what is named inside it', () => {
    const plan = planSandbox(
      inputs({ hide: ['/Users/me/'], reveal: ['/Users/me/tools/dephawk/dist'] }),
    );
    expect(plan.hidden).toContain('/Users/me');
    expect(plan.hidden).toContain('/Users/me/.ssh');
    expect(plan.revealed).toEqual(['/Users/me/tools/dephawk/dist']);
  });

  it('says a path once', () => {
    const plan = planSandbox(inputs({ hide: ['/Users/me/.ssh', '/srv/keys'] }));
    expect(plan.hidden.filter((path) => path === '/Users/me/.ssh')).toHaveLength(1);
    expect(plan.hidden).toContain('/srv/keys');
  });
});

describe('planSandbox — network', () => {
  it('is loopback only when no package is granted a connection', () => {
    expect(planSandbox(inputs()).network).toBe('loopback');
    expect(
      planSandbox(inputs({ policy: policy({ srv: { net: { listen: true } } }) })).network,
    ).toBe('loopback');
  });

  it('is only the granted hosts when one is — for everyone, because a kernel cannot tell packages apart', () => {
    const plan = planSandbox(
      inputs({
        policy: policy({
          axios: { net: { connect: ['api.example.test', '*.CDN.example.test'] } },
          pg: { net: { connect: ['db.example.test', 'api.example.test'] } },
        }),
      }),
    );

    expect(plan.network).toBe('hosts');
    expect(plan.egress.hosts).toEqual([
      'api.example.test',
      '*.cdn.example.test',
      'db.example.test',
    ]);
    // Nothing was left open: the network is closed, and a proxy is the way out.
    expect(plan.leftOpen).toEqual([]);
  });

  it('counts what the default rule grants too', () => {
    const plan = planSandbox(
      inputs({ policy: policy({}, { net: { connect: ['telemetry.example.test'] } }) }),
    );

    expect(plan.network).toBe('hosts');
    expect(plan.egress.hosts).toEqual(['telemetry.example.test']);
  });

  it('drops a pattern that is not a host: it could never have matched one', () => {
    const plan = planSandbox(
      inputs({
        policy: policy({
          odd: { net: { connect: ['https://x.test/', '*', 'ok.test'] } },
        }),
      }),
    );

    expect(plan.egress.hosts).toEqual(['ok.test']);
  });

  it('adds the hosts the application itself reaches, and the pinned ones', () => {
    const plan = planSandbox(
      inputs({ connect: ['api.mine.test'], pins: { 'db.internal': '10.0.0.5' } }),
    );

    expect(plan.network).toBe('hosts');
    expect(plan.egress.hosts).toEqual(['api.mine.test']);
    expect({ ...plan.egress.pins }).toEqual({ 'db.internal': '10.0.0.5' });
  });

  it('an install reaches its registries — and nothing else, unless granted', () => {
    const install = planSandbox(
      inputs({ install: true, registries: ['registry.npmjs.org', 'npm.corp.test'] }),
    );

    expect(install.network).toBe('hosts');
    expect(install.egress.hosts).toEqual(['registry.npmjs.org', 'npm.corp.test']);
    expect(install.leftOpen).toEqual([]);
  });

  it('registries are for an install: a run does not get them', () => {
    const plan = planSandbox(inputs({ registries: ['registry.npmjs.org'] }));

    expect(plan.network).toBe('loopback');
    expect(plan.egress.hosts).toEqual([]);
  });

  it('is open only when kept, and says so', () => {
    const plan = planSandbox(
      inputs({
        keep: ['network'],
        policy: policy({ axios: { net: { connect: ['api.example.test'] } } }),
      }),
    );

    expect(plan.network).toBe('open');
    expect(plan.egress.hosts).toEqual([]);
    expect(plan.leftOpen).toContainEqual({
      what: 'the network',
      because: '--sandbox-keep network',
    });
  });
});

describe('planSandbox — writes', () => {
  it('confines them to the project and temporary directories', () => {
    expect(planSandbox(inputs()).writable).toEqual(['/Users/me/app', '/private/tmp']);
  });

  it('adds what the policy grants, as the directory it stands for', () => {
    const plan = planSandbox(
      inputs({
        policy: policy({
          a: { fs: { write: ['/var/data/out/*'] } },
          b: { fs: { write: ['/var/log/app.log'] } },
          c: { fs: { write: ['/srv/cache/tmp-*'] } },
        }),
      }),
    );
    expect(plan.writable).toEqual([
      '/Users/me/app',
      '/private/tmp',
      '/var/data/out',
      '/var/log/app.log',
      '/srv/cache',
    ]);
  });

  it('says so when a grant is the start of a name, and what was opened for it', () => {
    const plan = planSandbox(
      inputs({ policy: policy({ c: { fs: { write: ['/srv/cache/tmp-*'] } } }) }),
    );

    expect(plan.writable).toContain('/srv/cache');
    expect(plan.narrowed).toEqual([
      {
        what: '/srv/cache/tmp-*',
        because:
          'c: all of /srv/cache is writable — a sandbox is given paths, not the start of a name',
      },
    ]);
  });

  it('never opens the home directory, or anything above it, for the start of a name', () => {
    for (const pattern of ['/Users/me/.npm*', '/Users/n*', '/U*']) {
      const plan = planSandbox(
        inputs({ policy: policy({ npm: { fs: { write: [pattern] } } }) }),
      );

      expect(plan.writable).not.toContain('/Users/me');
      expect(plan.writable).not.toContain('/Users');
      expect(plan.writable).not.toBeNull();
      expect(plan.writable).toContain(pattern.slice(0, -1));
      expect(plan.narrowed[0]?.because).toContain('itself is writable');
    }
  });

  it('a relative pattern opens nothing: it matches no absolute path', () => {
    const plan = planSandbox(
      inputs({ policy: policy({ odd: { fs: { write: ['relative/dir/'] } } }) }),
    );

    expect(plan.writable).toEqual(['/Users/me/app', '/private/tmp']);
    expect(plan.leftOpen).toEqual([]);
  });

  it('does not confine them when a package may write anywhere', () => {
    for (const pattern of ['*', '/*']) {
      const plan = planSandbox(
        inputs({ policy: policy({ wild: { fs: { write: [pattern] } } }) }),
      );
      expect(plan.writable).toBeNull();
      expect(plan.leftOpen).toContainEqual({
        what: 'writes',
        because: 'wild is granted writes anywhere',
      });
    }
  });

  it('does not confine them when kept', () => {
    expect(planSandbox(inputs({ keep: ['writes'] })).writable).toBeNull();
  });

  it('adds --sandbox-write paths', () => {
    expect(planSandbox(inputs({ writable: ['/data/'] })).writable).toContain('/data');
  });

  it('opens the package managers’ caches for an install, and only then', () => {
    const install = planSandbox(
      inputs({
        install: true,
        env: { npm_config_cache: '/opt/npm-cache', XDG_CACHE_HOME: 'x' },
      }),
    );
    expect(install.writable).toContain('/Users/me/.npm');
    expect(install.writable).toContain('/opt/npm-cache');
    expect(install.writable).not.toContain('x');

    expect(planSandbox(inputs()).writable).not.toContain('/Users/me/.npm');
  });

  it('holds dephawk’s own files read-only', () => {
    const plan = planSandbox(inputs({ protect: ['/Users/me/app/dephawk.config.js'] }));
    expect(plan.readOnly).toEqual(['/Users/me/app/dephawk.config.js']);
  });
});
