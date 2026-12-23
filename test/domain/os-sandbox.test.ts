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

  it('leaves the whole store open for a grant of one file in it', () => {
    const plan = planSandbox(
      inputs({
        policy: policy({ git: { fs: { read: ['/Users/me/.ssh/known_hosts'] } } }),
      }),
    );
    expect(plan.hidden).not.toContain('/Users/me/.ssh');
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
    expect(plan.hidden).not.toContain('/Users/me/.aws');
    expect(plan.leftOpen).toContainEqual({
      what: '/Users/me/.npmrc',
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

describe('planSandbox — network', () => {
  it('is loopback only when no package is granted a connection', () => {
    expect(planSandbox(inputs()).network).toBe('loopback');
    expect(
      planSandbox(inputs({ policy: policy({ srv: { net: { listen: true } } }) })).network,
    ).toBe('loopback');
  });

  it('is open when one is, because a kernel cannot tell packages apart', () => {
    const plan = planSandbox(
      inputs({ policy: policy({ axios: { net: { connect: ['api.example.test'] } } }) }),
    );
    expect(plan.network).toBe('open');
    expect(plan.leftOpen).toContainEqual({
      what: 'the network',
      because: 'axios is granted connections',
    });
  });

  it('is open when kept, and for an install', () => {
    expect(planSandbox(inputs({ keep: ['network'] })).network).toBe('open');
    const install = planSandbox(inputs({ install: true }));
    expect(install.network).toBe('open');
    expect(install.leftOpen).toContainEqual({
      what: 'the network',
      because: 'an install downloads',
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

  it('does not confine them when a package may write anywhere', () => {
    for (const pattern of ['*', '/*', 'relative/dir/']) {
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
