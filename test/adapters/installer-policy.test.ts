import { describe, expect, it } from 'vitest';
import { normalizePolicy } from '../../src/adapters/config/normalize-policy.js';
import { resolveEnvPolicy } from '../../src/adapters/config/policy-loader.js';

const installer = {
  name: 'npm',
  roots: ['/opt/node/lib/node_modules/npm'],
  registries: ['registry.npmjs.org'],
  projects: ['/work/app'],
  stores: ['/home/you/.npm'],
};

describe('who may say what the package manager is', () => {
  // A config file is committed with the project, and a dependency that got to
  // write one would name its own directory.
  it('a config file may not', () => {
    expect(normalizePolicy({ mode: 'enforce', installer }).installer).toBeUndefined();
  });

  it('the policy the CLI hands the process tree may', () => {
    const policy = resolveEnvPolicy({
      DEPHAWK_POLICY: JSON.stringify({
        mode: 'enforce',
        default: {},
        packages: {},
        installer,
      }),
    });
    expect(policy.installer).toEqual(installer);
  });

  it.each([
    ['no roots', { ...installer, roots: [] }],
    ['roots that are not a list', { ...installer, roots: '/opt/node' }],
    ['an empty root', { ...installer, roots: [''] }],
    ['a root that is not text', { ...installer, roots: [42] }],
    ['no name', { ...installer, name: undefined }],
    ['no registries', { ...installer, registries: undefined }],
    ['no projects', { ...installer, projects: null }],
    ['no stores', { ...installer, stores: 'x' }],
    ['not an object', 'npm'],
  ])('a profile with %s is dropped whole', (_what, broken) => {
    expect(
      normalizePolicy({ installer: broken }, { fromCli: true }).installer,
    ).toBeUndefined();
  });

  it('keeps nothing else that came with it', () => {
    const policy = normalizePolicy(
      { installer: { ...installer, extra: { spawn: true } } },
      { fromCli: true },
    );
    expect(policy.installer).toEqual(installer);
  });
});
