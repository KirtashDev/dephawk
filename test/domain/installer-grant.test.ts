import { describe, expect, it } from 'vitest';
import type { Capability } from '../../src/domain/capability.js';
import type { CapabilityRequest } from '../../src/domain/capability-request.js';
import { installerMay, type InstallerProfile } from '../../src/domain/installer.js';
import { RulePolicyEngine } from '../../src/domain/policy-engine.js';
import type { Policy } from '../../src/domain/policy.js';

const ROOT = '/opt/node/lib/node_modules/npm';
const PROJECT = '/work/app';

const installer: InstallerProfile = {
  name: 'npm',
  roots: [ROOT],
  registries: ['registry.npmjs.org'],
  projects: [PROJECT],
  stores: ['/home/you/.npm'],
};

// The policy nobody wrote: what `guard --enforce` runs with when there is no
// config file. Everything sensitive is refused to every package.
const none: Policy = { mode: 'enforce', default: {}, packages: {} };
const withInstaller: Policy = { ...none, installer };

function req(
  capability: Capability,
  detail: string,
  extra: Partial<CapabilityRequest> = {},
): CapabilityRequest {
  return {
    capability,
    detail,
    package: '@npmcli/config',
    origin: 'dependency',
    stack: [],
    installer: true,
    ...extra,
  };
}

/** The same call with nothing said about whose stack it is. */
function unmarked(capability: Capability, detail: string): CapabilityRequest {
  const { installer: _mark, ...rest } = req(capability, detail);
  return rest;
}

/** Everything npm was seen doing on a real install, and pnpm on another. */
const INSTALL: readonly (readonly [Capability, string])[] = [
  ['env.read', 'NPM_TOKEN'],
  ['fs.read', `${PROJECT}/.npmrc`],
  ['fs.read', '/home/you/.npmrc'],
  ['net.resolve', 'registry.npmjs.org'],
  ['net.connect', 'registry.npmjs.org:443'],
  ['net.connect', 'https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz'],
  // A scoped package: the `@` is in the path, the host is still the registry.
  [
    'net.connect',
    'https://registry.npmjs.org/@esbuild/darwin-arm64/-/darwin-arm64-0.21.5.tgz',
  ],
  ['fs.write', `${PROJECT}/node_modules/is-number/package.json`],
  ['fs.write', `${PROJECT}/node_modules/is-number/index.js`],
  // The CI files packages ship, unpacked like any other file.
  ['fs.write', `${PROJECT}/node_modules/pump/.travis.yml`],
  ['fs.write', `${PROJECT}/node_modules/fast-uri/.github/workflows/ci.yml`],
  ['fs.write', '/home/you/.npm/_npx/abc123/node_modules/semver/package.json'],
  ['process.spawn', 'sh -c node setup.js'],
  ['process.spawn', `${ROOT}/dist/worker.js`],
  ['process.native', `${ROOT}/dist/reflink.darwin-arm64.node`],
  ['process.native', 'process.binding(util)'],
  ['data.egress', 'env:NPM_TOKEN → registry.npmjs.org'],
  // A file unpacked with its execute bit, in the installer's own store.
  ['fs.executable', '/home/you/.npm/_cacache/tmp/git-clone-1/bin/run'],
];

/** What is refused to the installer as to anyone. */
const NEVER: readonly (readonly [Capability, string])[] = [
  ['fs.read', '/home/you/.ssh/id_ed25519'],
  ['fs.read', '/home/you/.aws/credentials'],
  ['fs.read', '/home/you/.claude/.credentials.json'],
  ['fs.write', '/home/you/.npmrc'],
  ['fs.write', '/home/you/.bashrc'],
  ['fs.write', `${PROJECT}/.github/workflows/ci.yml`],
  ['fs.write', '/elsewhere/node_modules/left-pad/.travis.yml'],
  ['fs.write', '/elsewhere/node_modules/left-pad/package.json'],
  ['fs.executable', '/home/you/.solidity/linux_amd64'],
  ['fs.executable', '/tmp/payload'],
  ['fs.executable', '(descriptor 21, path unknown)'],
  ['net.connect', 'https://collector.example/drop'],
  // The registry's name after an `@` in the path names no registry.
  ['net.connect', 'https://collector.example/@registry.npmjs.org/drop'],
  ['net.connect', 'https://collector.example/drop?to=@registry.npmjs.org'],
  ['net.connect', 'http://169.254.169.254/latest/meta-data/'],
  ['net.resolve', 'collector.example'],
  ['net.listen', '127.0.0.1:0'],
  ['process.spawn', 'npm publish'],
  ['process.native', 'process.binding(fs)'],
  ['process.native', 'process.binding(spawn_sync)'],
  ['process.native', `${PROJECT}/node_modules/evil/build/Release/evil.node`],
  ['code.eval', 'vm.runInThisContext'],
  ['process.memory', 'v8.writeHeapSnapshot'],
  ['env.write', 'NODE_TLS_REJECT_UNAUTHORIZED=0'],
  ['data.egress', 'env:NPM_TOKEN → collector.example'],
  ['data.egress', 'file:/home/you/.ssh/id_ed25519 → collector.example'],
];

describe('installerMay', () => {
  it.each(INSTALL)('%s %s', (capability, detail) => {
    expect(installerMay({ capability, detail, origin: 'dependency' }, installer)).toBe(
      true,
    );
  });

  it.each(NEVER)('never %s %s', (capability, detail) => {
    expect(installerMay({ capability, detail, origin: 'dependency' }, installer)).toBe(
      false,
    );
  });
});

describe('the policy engine, in the package manager’s own process', () => {
  const engine = new RulePolicyEngine(withInstaller, [], true);

  it.each(INSTALL)(
    'allows the installer %s %s with no policy written',
    (capability, detail) => {
      expect(engine.evaluate(req(capability, detail)).allowed).toBe(true);
    },
  );

  it.each(NEVER)('refuses the installer %s %s', (capability, detail) => {
    expect(engine.evaluate(req(capability, detail)).allowed).toBe(false);
  });

  it('still says what was sensitive about it', () => {
    expect(engine.evaluate(req('env.read', 'NPM_TOKEN'))).toEqual({
      allowed: true,
      sensitive: true,
    });
  });

  it('gives nothing to a call somebody else is on the stack of', () => {
    expect(
      engine.evaluate(req('env.read', 'NPM_TOKEN', { installer: false })).allowed,
    ).toBe(false);
    expect(engine.evaluate(unmarked('env.read', 'NPM_TOKEN')).allowed).toBe(false);
  });

  it('is not asked who else was involved: everyone on that stack is the installer', () => {
    const chained = new RulePolicyEngine(
      { ...withInstaller, authority: 'chain' },
      [],
      true,
    );
    const verdict = chained.evaluate(
      req('process.spawn', 'sh -c node setup.js', {
        package: '@npmcli/promise-spawn',
        others: ['@npmcli/run-script', '@npmcli/arborist'],
      }),
    );
    expect(verdict).toEqual({ allowed: true, sensitive: true });
  });

  it('cannot write dephawk’s own files either', () => {
    const guarded = new RulePolicyEngine(
      withInstaller,
      ['/tmp/dephawk/events.jsonl'],
      true,
    );
    expect(guarded.evaluate(req('fs.write', '/tmp/dephawk/events.jsonl')).mandatory).toBe(
      true,
    );
    expect(
      guarded.evaluate(req('fs.write', `${PROJECT}/node_modules/x/dephawk.config.js`))
        .allowed,
    ).toBe(false);
  });
});

describe('the policy engine, in any other process', () => {
  // A lifecycle script's process is handed the same policy, profile and all.
  const engine = new RulePolicyEngine(withInstaller, [], false);

  it.each(INSTALL)(
    'gives a call marked as the installer’s nothing: %s %s',
    (capability, detail) => {
      const marked = engine.evaluate(req(capability, detail));
      const plain = new RulePolicyEngine(none).evaluate(unmarked(capability, detail));
      expect(marked).toEqual(plain);
    },
  );

  it('and with no profile in the policy the mark means nothing anywhere', () => {
    const engineWithout = new RulePolicyEngine(none, [], true);
    expect(engineWithout.evaluate(req('env.read', 'NPM_TOKEN')).allowed).toBe(false);
  });
});
