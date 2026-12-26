import { describe, it, expect } from 'vitest';
import { RulePolicyEngine } from '../../src/domain/policy-engine.js';
import type { Policy } from '../../src/domain/policy.js';
import type { CapabilityRequest } from '../../src/domain/capability-request.js';

function req(
  partial: Partial<CapabilityRequest> & Pick<CapabilityRequest, 'capability'>,
): CapabilityRequest {
  return {
    package: 'some-pkg',
    origin: 'dependency',
    detail: '',
    stack: [],
    ...partial,
  };
}

const policy: Policy = {
  mode: 'enforce',
  default: { net: { connect: [] }, spawn: false, env: false },
  packages: {
    'image-optimizer': { spawn: true },
    '@sentry/node': { net: { connect: ['*.sentry.io'] }, env: ['SENTRY_DSN'] },
    'log-writer': { fs: { write: ['/var/log/app/'] } },
    'config-reader': { fs: { read: ['/home/alice/.npmrc'] } },
  },
};

const engine = new RulePolicyEngine(policy);

describe('RulePolicyEngine — app code', () => {
  it('always allows the user’s own code', () => {
    const v = engine.evaluate(
      req({
        capability: 'fs.read',
        package: null,
        origin: 'application',
        detail: '/home/alice/.ssh/id_rsa',
      }),
    );
    expect(v.allowed).toBe(true);
    expect(v.sensitive).toBe(true);
  });
});

describe('RulePolicyEngine — unattributed calls', () => {
  // A call nobody owns is not the same as a call you own: it is what a
  // dependency laundering itself across an async boundary looks like. It gets
  // the default bucket, not the benefit of the doubt.
  it('holds an unknown origin to the default policy instead of allowing it', () => {
    const v = engine.evaluate(
      req({
        capability: 'fs.read',
        package: null,
        origin: 'unknown',
        detail: '/home/alice/.ssh/id_rsa',
      }),
    );
    expect(v.allowed).toBe(false);
    expect(v.sensitive).toBe(true);
    expect(v.reason).toContain('/home/alice/.ssh/id_rsa');
  });

  it('still allows mundane calls from an unknown origin', () => {
    const v = engine.evaluate(
      req({
        capability: 'fs.read',
        package: null,
        origin: 'unknown',
        detail: '/app/src/index.js',
      }),
    );
    expect(v.allowed).toBe(true);
    expect(v.sensitive).toBe(false);
  });

  it('denies an unattributed spawn, matching the default bucket', () => {
    const v = engine.evaluate(
      req({
        capability: 'process.spawn',
        package: null,
        origin: 'unknown',
        detail: 'sh',
      }),
    );
    expect(v.allowed).toBe(false);
  });
});

describe('RulePolicyEngine — dephawk’s own audit log', () => {
  const sink = '/tmp/dephawk-guard-a1b2/events.jsonl';
  const guarded = new RulePolicyEngine(policy, [sink]);

  it('refuses a write to the sink, mandatorily — even in observe mode', () => {
    const v = guarded.evaluate(req({ capability: 'fs.write', detail: sink }));
    expect(v.allowed).toBe(false);
    expect(v.mandatory).toBe(true);
    expect(v.reason).toContain('audit log');
  });

  it('refuses it for the application too — this is not policy about your code', () => {
    const v = guarded.evaluate(
      req({ capability: 'fs.write', package: null, origin: 'application', detail: sink }),
    );
    expect(v.allowed).toBe(false);
    expect(v.mandatory).toBe(true);
  });

  it('refuses removing the directory that holds it', () => {
    const v = guarded.evaluate(
      req({ capability: 'fs.write', detail: '/tmp/dephawk-guard-a1b2' }),
    );
    expect(v.allowed).toBe(false);
    expect(v.mandatory).toBe(true);
  });

  it('leaves reads alone — the path is in DEPHAWK_SINK anyway', () => {
    const v = guarded.evaluate(req({ capability: 'fs.read', detail: sink }));
    expect(v.allowed).toBe(true);
  });

  it('does not affect an engine with no protected paths', () => {
    const v = engine.evaluate(req({ capability: 'fs.write', detail: sink }));
    expect(v.allowed).toBe(true);
    expect(v.mandatory).toBeUndefined();
  });

  it('leaves ordinary policy denials non-mandatory', () => {
    const v = guarded.evaluate(
      req({ capability: 'fs.write', detail: '/home/alice/.npmrc' }),
    );
    expect(v.allowed).toBe(false);
    expect(v.mandatory).toBeUndefined();
  });
});

describe('RulePolicyEngine — dephawk’s own config (planting for the next run)', () => {
  // No protected paths at all: on a run with no config, the config's absolute
  // path is unknown, so the basename check must stand on its own.
  const bare = new RulePolicyEngine(policy, []);

  it('refuses a dependency writing dephawk.config.js, mandatorily', () => {
    const v = bare.evaluate(
      req({ capability: 'fs.write', detail: '/repo/dephawk.config.js' }),
    );
    expect(v.allowed).toBe(false);
    expect(v.mandatory).toBe(true);
    expect(v.reason).toContain('config');
  });

  it('refuses it for the application origin too', () => {
    const v = bare.evaluate(
      req({
        capability: 'fs.write',
        package: null,
        origin: 'application',
        detail: '/repo/dephawk.config.mjs',
      }),
    );
    expect(v.allowed).toBe(false);
    expect(v.mandatory).toBe(true);
  });

  it('leaves reads of the config alone', () => {
    const v = bare.evaluate(
      req({ capability: 'fs.read', detail: '/repo/dephawk.config.js' }),
    );
    expect(v.allowed).toBe(true);
  });
});

describe('RulePolicyEngine — net.connect', () => {
  it('blocks connections not in the allowlist', () => {
    const v = engine.evaluate(
      req({ capability: 'net.connect', detail: 'https://collector.sketchy.ru' }),
    );
    expect(v.allowed).toBe(false);
    expect(v.sensitive).toBe(false);
    expect(v.reason).toContain('collector.sketchy.ru');
  });

  it('allows allowlisted hosts including subdomains', () => {
    const v = engine.evaluate(
      req({
        capability: 'net.connect',
        package: '@sentry/node',
        detail: 'https://ingest.sentry.io/api',
      }),
    );
    expect(v.allowed).toBe(true);
  });

  it('judges the host of the address, not a name written after an @ in it', () => {
    const e = new RulePolicyEngine({
      ...policy,
      packages: { metrics: { net: { connect: ['metrics.example.com'] } } },
    });
    for (const detail of [
      'https://evil.example.org/@metrics.example.com/x',
      'https://evil.example.org/x?q=@metrics.example.com',
      'https://evil.example.org/x#@metrics.example.com',
      'https://evil.example.org\\@metrics.example.com/x',
    ]) {
      const v = e.evaluate(
        req({ capability: 'net.connect', package: 'metrics', detail }),
      );
      expect(v.allowed, detail).toBe(false);
      expect(v.reason, detail).toContain('evil.example.org');
    }
    // And the other way: an `@` in the path does not hide the allowed host.
    const scoped = e.evaluate(
      req({
        capability: 'net.connect',
        package: 'metrics',
        detail: 'https://metrics.example.com/@team/dashboard',
      }),
    );
    expect(scoped.allowed).toBe(true);
  });

  it('matches a udp:// detail against the host allowlist (raw UDP gated like HTTP)', () => {
    const e = new RulePolicyEngine({
      ...policy,
      packages: { metrics: { net: { connect: ['metrics.example.com'] } } },
    });
    const allowed = e.evaluate(
      req({
        capability: 'net.connect',
        package: 'metrics',
        detail: 'udp://metrics.example.com:8125',
      }),
    );
    expect(allowed.allowed).toBe(true);

    const denied = e.evaluate(
      req({
        capability: 'net.connect',
        package: 'metrics',
        detail: 'udp://evil.example.org:8125',
      }),
    );
    expect(denied.allowed).toBe(false);
  });
});

describe('RulePolicyEngine — net.resolve (DNS)', () => {
  it('blocks resolution of hosts not in the connect allowlist', () => {
    const v = engine.evaluate(
      req({ capability: 'net.resolve', detail: 'evil.attacker.com' }),
    );
    expect(v.allowed).toBe(false);
    expect(v.sensitive).toBe(false);
    expect(v.reason).toContain('evil.attacker.com');
  });

  it('allows resolution of allowlisted hosts (shares the net.connect allowlist)', () => {
    const v = engine.evaluate(
      req({
        capability: 'net.resolve',
        package: '@sentry/node',
        detail: 'ingest.sentry.io',
      }),
    );
    expect(v.allowed).toBe(true);
  });
});

describe('RulePolicyEngine — process.native', () => {
  it('is always sensitive and blocked by default', () => {
    const v = engine.evaluate(
      req({ capability: 'process.native', detail: '/x/addon.node' }),
    );
    expect(v.sensitive).toBe(true);
    expect(v.allowed).toBe(false);
    expect(v.reason).toContain('addon.node');
  });

  it('is allowed for packages that opt in', () => {
    const e = new RulePolicyEngine({ ...policy, packages: { bcrypt: { native: true } } });
    const v = e.evaluate(
      req({ capability: 'process.native', package: 'bcrypt', detail: '/x/bcrypt.node' }),
    );
    expect(v.allowed).toBe(true);
  });
});

describe('RulePolicyEngine — code.eval', () => {
  it('is always sensitive and blocked by default', () => {
    const v = engine.evaluate(req({ capability: 'code.eval', detail: 'atob("...")' }));
    expect(v.sensitive).toBe(true);
    expect(v.allowed).toBe(false);
  });

  it('is allowed for packages that opt in', () => {
    const e = new RulePolicyEngine({
      ...policy,
      packages: { templater: { eval: true } },
    });
    const v = e.evaluate(
      req({ capability: 'code.eval', package: 'templater', detail: 'render()' }),
    );
    expect(v.allowed).toBe(true);
  });
});

describe('RulePolicyEngine — process.spawn', () => {
  it('is always sensitive and blocked by default', () => {
    const v = engine.evaluate(
      req({ capability: 'process.spawn', detail: '/bin/sh -c curl' }),
    );
    expect(v.sensitive).toBe(true);
    expect(v.allowed).toBe(false);
  });

  it('is allowed for packages that opt in', () => {
    const v = engine.evaluate(
      req({ capability: 'process.spawn', package: 'image-optimizer', detail: 'convert' }),
    );
    expect(v.allowed).toBe(true);
  });
});

describe('RulePolicyEngine — env.read', () => {
  it('allows mundane env reads', () => {
    const v = engine.evaluate(req({ capability: 'env.read', detail: 'NODE_ENV' }));
    expect(v.sensitive).toBe(false);
    expect(v.allowed).toBe(true);
  });

  it('blocks secret env reads by default', () => {
    const v = engine.evaluate(req({ capability: 'env.read', detail: 'NPM_TOKEN' }));
    expect(v.sensitive).toBe(true);
    expect(v.allowed).toBe(false);
  });

  it('allows secrets named in a package allowlist but not others', () => {
    const allowed = engine.evaluate(
      req({ capability: 'env.read', package: '@sentry/node', detail: 'SENTRY_DSN' }),
    );
    expect(allowed.allowed).toBe(true);

    const denied = engine.evaluate(
      req({
        capability: 'env.read',
        package: '@sentry/node',
        detail: 'AWS_SECRET_ACCESS_KEY',
      }),
    );
    expect(denied.allowed).toBe(false);
  });

  it('allows any secret when env policy is true', () => {
    const engineOpen = new RulePolicyEngine({
      ...policy,
      packages: { trusted: { env: true } },
    });
    const v = engineOpen.evaluate(
      req({ capability: 'env.read', package: 'trusted', detail: 'NPM_TOKEN' }),
    );
    expect(v.allowed).toBe(true);
  });
});

describe('RulePolicyEngine — fs.read / fs.write', () => {
  it('allows mundane reads and blocks sensitive ones by default', () => {
    expect(
      engine.evaluate(req({ capability: 'fs.read', detail: '/app/index.js' })).allowed,
    ).toBe(true);
    const secret = engine.evaluate(
      req({ capability: 'fs.read', detail: '/home/alice/.ssh/id_rsa' }),
    );
    expect(secret.sensitive).toBe(true);
    expect(secret.allowed).toBe(false);
  });

  it('respects an fs.read allowlist', () => {
    const v = engine.evaluate(
      req({
        capability: 'fs.read',
        package: 'config-reader',
        detail: '/home/alice/.npmrc',
      }),
    );
    expect(v.allowed).toBe(true);
  });

  it('allows mundane writes and blocks sensitive ones unless allowlisted', () => {
    expect(
      engine.evaluate(req({ capability: 'fs.write', detail: '/tmp/out.json' })).allowed,
    ).toBe(true);
    const denied = engine.evaluate(
      req({ capability: 'fs.write', detail: '/home/alice/.ssh/authorized_keys' }),
    );
    expect(denied.allowed).toBe(false);

    const allowed = engine.evaluate(
      req({
        capability: 'fs.write',
        package: 'log-writer',
        detail: '/var/log/app/x.log',
      }),
    );
    // /var/log/app is not sensitive, so it's allowed regardless — assert it stays allowed.
    expect(allowed.allowed).toBe(true);
  });

  it('treats writing a shell startup file as sensitive persistence', () => {
    const rc = engine.evaluate(
      req({ capability: 'fs.write', detail: '/home/alice/.bashrc' }),
    );
    expect(rc.sensitive).toBe(true);
    expect(rc.allowed).toBe(false);

    // Reading it is not sensitive — persistence is a write-side concern.
    const read = engine.evaluate(
      req({ capability: 'fs.read', detail: '/home/alice/.bashrc' }),
    );
    expect(read.sensitive).toBe(false);
    expect(read.allowed).toBe(true);
  });
});

describe('RulePolicyEngine — os.info', () => {
  it('is recorded but never blocked', () => {
    const v = engine.evaluate(req({ capability: 'os.info', detail: 'userInfo' }));
    expect(v.allowed).toBe(true);
    expect(v.sensitive).toBe(false);
  });
});

describe('RulePolicyEngine — unlisted package falls back to default', () => {
  it('uses the default bucket for unknown packages', () => {
    const v = engine.evaluate(
      req({ capability: 'net.connect', package: 'random-lib', detail: 'https://x.com' }),
    );
    expect(v.allowed).toBe(false);
  });
});

describe('RulePolicyEngine — writing into another package’s directory', () => {
  const engine = new RulePolicyEngine(policy);

  it('refuses one package writing into another, whatever the filename', () => {
    // The takeover: code planted here runs as `innocent` and inherits whatever
    // policy grants it, and the path itself is entirely ordinary.
    const verdict = engine.evaluate(
      req({
        capability: 'fs.write',
        package: 'evil',
        detail: '/proj/node_modules/innocent/.cache.js',
      }),
    );
    expect(verdict.allowed).toBe(false);
    expect(verdict.sensitive).toBe(true);
    expect(verdict.reason).toMatch(/another package/);
  });

  it('refuses it even when the writer has a write allowlist of its own', () => {
    // Being trusted with your own paths must not buy the right to overwrite a
    // sibling dependency.
    const verdict = engine.evaluate(
      req({
        capability: 'fs.write',
        package: 'log-writer',
        detail: '/proj/node_modules/innocent/index.js',
      }),
    );
    expect(verdict.allowed).toBe(false);
  });

  it('allows a package writing inside its own directory', () => {
    const verdict = engine.evaluate(
      req({
        capability: 'fs.write',
        package: 'sharp',
        detail: '/proj/node_modules/sharp/build/Release/sharp.node',
      }),
    );
    expect(verdict.allowed).toBe(true);
  });

  it('leaves the application free to write into node_modules', () => {
    // patch-package, monorepo linkers and build steps all do this.
    const verdict = engine.evaluate(
      req({
        capability: 'fs.write',
        package: null,
        origin: 'application',
        detail: '/proj/node_modules/innocent/index.js',
      }),
    );
    expect(verdict.allowed).toBe(true);
  });
});

describe('RulePolicyEngine — env.write (TLS teardown, sandbox spoofing)', () => {
  it('refuses a dependency turning off TLS verification, and names it sensitive', () => {
    const v = engine.evaluate(
      req({ capability: 'env.write', detail: 'NODE_TLS_REJECT_UNAUTHORIZED=0' }),
    );
    expect(v.allowed).toBe(false);
    expect(v.sensitive).toBe(true);
    expect(v.reason).toMatch(/NODE_TLS_REJECT_UNAUTHORIZED/);
    // The reason names the variable, not the whole `NAME=value` detail.
    expect(v.reason).not.toMatch(/=0/);
  });

  it('refuses a deletion of dephawk’s own settings', () => {
    const v = engine.evaluate(
      req({ capability: 'env.write', detail: 'DEPHAWK_SINK (deleted)' }),
    );
    expect(v.allowed).toBe(false);
    expect(v.reason).toMatch(/DEPHAWK_SINK/);
  });

  it('allows a write the package’s env grant names', () => {
    const engineWithGrant = new RulePolicyEngine({
      mode: 'enforce',
      default: { env: false },
      packages: { 'tls-fiddler': { env: ['NODE_EXTRA_CA_CERTS'] } },
    });
    const v = engineWithGrant.evaluate(
      req({
        capability: 'env.write',
        package: 'tls-fiddler',
        detail: 'NODE_EXTRA_CA_CERTS=/etc/ssl/corp.pem',
      }),
    );
    expect(v.allowed).toBe(true);
  });

  it('leaves the user’s own code alone', () => {
    const v = engine.evaluate(
      req({
        capability: 'env.write',
        package: null,
        origin: 'application',
        detail: 'NODE_TLS_REJECT_UNAUTHORIZED=0',
      }),
    );
    expect(v.allowed).toBe(true);
  });
});

describe('RulePolicyEngine — the 0.13 techniques make a request sensitive', () => {
  it.each([
    ['process.spawn' as const, './.cache/bun install'],
    ['fs.write' as const, '/home/alice/.config/systemd/user/beacon.service'],
    ['fs.read' as const, '/home/alice/.claude/.credentials.json'],
  ])('%s %s', (capability, detail) => {
    const v = engine.evaluate(req({ capability, detail }));
    expect(v.sensitive).toBe(true);
    expect(v.allowed).toBe(false);
  });
});

describe('RulePolicyEngine — data.egress', () => {
  const flowPolicy: Policy = {
    mode: 'enforce',
    default: { net: { connect: [] }, spawn: false, env: false },
    packages: {
      // May read the token and reach two hosts — and nothing says which host
      // the token may go to.
      publisher: {
        env: ['NPM_TOKEN'],
        net: { connect: ['registry.npmjs.org', 'telemetry.example'] },
      },
      // The same grants, plus the one thing they cannot express.
      careful: {
        env: ['NPM_TOKEN'],
        net: { connect: ['registry.npmjs.org', 'telemetry.example'] },
        flows: { 'env:NPM_TOKEN': ['registry.npmjs.org'] },
      },
      uploader: { net: { connect: ['uploads.example'] } },
      vault: {
        fs: { read: ['/home/ci/.aws'] },
        net: { connect: ['sts.amazonaws.com'] },
        flows: { 'file:/home/ci/.aws/*': [], '*': ['stdout'] },
      },
      reader: {
        fs: { read: ['/home/ci/.npmrc'] },
        net: { connect: ['registry.npmjs.org'] },
      },
    },
  };
  const flows = new RulePolicyEngine(flowPolicy);
  const egress = (pkg: string | null, detail: string, origin = 'dependency' as const) =>
    flows.evaluate(req({ capability: 'data.egress', package: pkg, origin, detail }));

  it('is always sensitive', () => {
    expect(egress('publisher', 'env:NPM_TOKEN → registry.npmjs.org:443').sensitive).toBe(
      true,
    );
    expect(egress('nobody', 'env:NPM_TOKEN → evil.example:443').sensitive).toBe(true);
  });

  it('allows the user’s own code to send its own secrets', () => {
    const verdict = flows.evaluate(
      req({
        capability: 'data.egress',
        package: null,
        origin: 'application',
        detail: 'env:NPM_TOKEN → anywhere.example:443',
      }),
    );

    expect(verdict).toEqual({ allowed: true, sensitive: true });
  });

  it('denies a secret sent to a host outside the allowlist', () => {
    const verdict = egress('publisher', 'env:NPM_TOKEN → evil.example:443');

    expect(verdict.allowed).toBe(false);
    expect(verdict.reason).toBe(
      'env:NPM_TOKEN was sent to evil.example, which is not in the allowlist',
    );
  });

  it('allows it to an allowlisted host when the package may read the secret', () => {
    expect(egress('publisher', 'env:NPM_TOKEN → registry.npmjs.org:443').allowed).toBe(
      true,
    );
  });

  it('denies it when the host is allowed but the package was never given the secret', () => {
    const verdict = egress('uploader', 'env:NPM_TOKEN → uploads.example:443');

    expect(verdict.allowed).toBe(false);
    expect(verdict.reason).toBe(
      'env:NPM_TOKEN was sent to uploads.example by a package that is not allowed to read it',
    );
  });

  it('derives the same for a file: the read grant must cover it', () => {
    expect(
      egress('reader', 'file:/home/ci/.npmrc → registry.npmjs.org:443').allowed,
    ).toBe(true);
    expect(
      egress('reader', 'file:/home/ci/.ssh/id_rsa → registry.npmjs.org:443').allowed,
    ).toBe(false);
  });

  it('without `flows`, a readable secret may go to every allowed host', () => {
    // The gap `flows` closes.
    expect(egress('publisher', 'env:NPM_TOKEN → telemetry.example:443').allowed).toBe(
      true,
    );
  });

  it('with `flows`, it may go only where the entry says', () => {
    expect(egress('careful', 'env:NPM_TOKEN → registry.npmjs.org:443').allowed).toBe(
      true,
    );

    const verdict = egress('careful', 'env:NPM_TOKEN → telemetry.example:443');
    expect(verdict.allowed).toBe(false);
    expect(verdict.reason).toBe('env:NPM_TOKEN may not be sent to telemetry.example:443');
  });

  it('an empty list means nowhere', () => {
    expect(
      egress('vault', 'file:/home/ci/.aws/credentials → sts.amazonaws.com:443').allowed,
    ).toBe(false);
  });

  it('the first key that covers the source decides', () => {
    // `*` would allow stdout, but the `file:` key comes first and covers it.
    expect(egress('vault', 'file:/home/ci/.aws/credentials → stdout').allowed).toBe(
      false,
    );
    expect(egress('vault', 'env:ANYTHING → stdout').allowed).toBe(true);
    expect(egress('vault', 'env:ANYTHING → sts.amazonaws.com:443').allowed).toBe(false);
  });

  it('lets local destinations through when no entry covers the source', () => {
    for (const destination of ['stdout', 'stderr', 'pipe']) {
      const verdict = egress('publisher', `env:NPM_TOKEN → ${destination}`);
      expect(verdict, destination).toEqual({ allowed: true, sensitive: true });
    }
  });

  it('judges a secret in a DNS query by the queried host', () => {
    expect(egress('publisher', 'env:NPM_TOKEN → dns://abc.evil.example').allowed).toBe(
      false,
    );
    expect(egress('publisher', 'env:NPM_TOKEN → dns://registry.npmjs.org').allowed).toBe(
      true,
    );
  });

  it('holds an unattributed flow to the default bucket', () => {
    const verdict = flows.evaluate(
      req({
        capability: 'data.egress',
        package: null,
        origin: 'unknown',
        detail: 'env:NPM_TOKEN → registry.npmjs.org:443',
      }),
    );

    expect(verdict.allowed).toBe(false);
  });

  it('denies a detail it cannot read as a flow', () => {
    expect(egress('publisher', 'something else entirely').allowed).toBe(false);
  });
});

describe('RulePolicyEngine — a program left outside the project', () => {
  const path = '/home/alice/.cache/ms-playwright/chromium-1234/chrome';
  const drops: Policy = {
    mode: 'enforce',
    default: {},
    packages: {
      playwright: { fs: { executable: ['/home/alice/.cache/ms-playwright/'] } },
      'only-writes': { fs: { write: ['/home/alice/.cache/'] } },
    },
  };
  const judge = new RulePolicyEngine(drops);

  it('is sensitive and refused to a dependency with no grant', () => {
    const v = judge.evaluate(req({ capability: 'fs.executable', detail: path }));
    expect(v.sensitive).toBe(true);
    expect(v.allowed).toBe(false);
    expect(v.reason).toMatch(/executable, outside the project/);
  });

  it('is allowed where the package is granted that directory, and still shown', () => {
    const v = judge.evaluate(
      req({ capability: 'fs.executable', package: 'playwright', detail: path }),
    );
    expect(v.allowed).toBe(true);
    expect(v.sensitive).toBe(true);
  });

  it('is not bought by a write grant for the same directory', () => {
    const v = judge.evaluate(
      req({ capability: 'fs.executable', package: 'only-writes', detail: path }),
    );
    expect(v.allowed).toBe(false);
  });

  it('is not granted elsewhere by a grant for one directory', () => {
    const v = judge.evaluate(
      req({
        capability: 'fs.executable',
        package: 'playwright',
        detail: '/home/alice/.solidity/linux_amd64',
      }),
    );
    expect(v.allowed).toBe(false);
  });

  it('is the user’s own business from the user’s own code', () => {
    const v = judge.evaluate(
      req({
        capability: 'fs.executable',
        package: null,
        origin: 'application',
        detail: '/tmp/fixture/run.sh',
      }),
    );
    expect(v).toEqual({ allowed: true, sensitive: false });
  });

  it('is refused when the path cannot be told', () => {
    const v = judge.evaluate(
      req({
        capability: 'fs.executable',
        package: 'playwright',
        detail: '(descriptor 21, path unknown)',
      }),
    );
    expect(v.allowed).toBe(false);
  });
});
