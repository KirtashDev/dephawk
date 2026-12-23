import { describe, it, expect } from 'vitest';
import {
  addedPackages,
  isPublicPackage,
  parseLockfile,
} from '../../src/domain/lockfile.js';

const names = (file: string, text: string): string[] =>
  parseLockfile(file, text)
    .map((pkg) => `${pkg.name}@${pkg.version}`)
    .sort();

describe('parseLockfile — package-lock.json', () => {
  const v3 = JSON.stringify({
    name: 'app',
    lockfileVersion: 3,
    packages: {
      '': { name: 'app', version: '1.0.0' },
      'node_modules/left-pad': {
        version: '1.3.0',
        resolved: 'https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz',
      },
      'node_modules/@scope/tool': { version: '2.0.1' },
      'node_modules/a/node_modules/left-pad': { version: '1.1.0' },
      'node_modules/alias': { name: 'real-name', version: '4.0.0' },
      'node_modules/linked': { resolved: 'packages/linked', link: true },
      'packages/linked': { version: '0.0.1' },
      'node_modules/from-git': { version: 'git+ssh://git@example.test/x.git#abc' },
      'node_modules/internal': {
        version: '1.0.0',
        resolved: 'https://npm.corp.example.test/internal/-/internal-1.0.0.tgz',
      },
    },
  });

  it('reads every installed package, nested copies and scopes included', () => {
    expect(names('package-lock.json', v3)).toEqual([
      '@scope/tool@2.0.1',
      'internal@1.0.0',
      'left-pad@1.1.0',
      'left-pad@1.3.0',
      'real-name@4.0.0',
    ]);
  });

  it('names an alias by what it is, not what it is installed as', () => {
    expect(names('package-lock.json', v3)).not.toContain('alias@4.0.0');
  });

  it('leaves out the project, workspace links and anything that is not a version', () => {
    const all = names('package-lock.json', v3).join(' ');
    expect(all).not.toContain('app@');
    expect(all).not.toContain('linked');
    expect(all).not.toContain('from-git');
  });

  it('keeps where each package comes from', () => {
    const host = (id: string): string | undefined =>
      parseLockfile('package-lock.json', v3).find(
        (pkg) => `${pkg.name}@${pkg.version}` === id,
      )?.host;
    expect(host('left-pad@1.3.0')).toBe('registry.npmjs.org');
    expect(host('internal@1.0.0')).toBe('npm.corp.example.test');
    expect(host('@scope/tool@2.0.1')).toBeUndefined();
  });

  it('reads the version 1 tree', () => {
    const v1 = JSON.stringify({
      lockfileVersion: 1,
      dependencies: {
        a: { version: '1.0.0', dependencies: { b: { version: '2.0.0' } } },
        c: { version: 'file:../c' },
      },
    });
    expect(names('npm-shrinkwrap.json', v1)).toEqual(['a@1.0.0', 'b@2.0.0']);
  });

  it('reads nothing from a file that is not JSON', () => {
    expect(parseLockfile('package-lock.json', '<<<<<<< HEAD')).toEqual([]);
  });
});

describe('parseLockfile — yarn.lock', () => {
  it('reads classic', () => {
    const classic = [
      '# yarn lockfile v1',
      '',
      '"@scope/tool@^2.0.0", "@scope/tool@^2.0.1":',
      '  version "2.0.1"',
      '  resolved "https://registry.yarnpkg.com/@scope/tool/-/tool-2.0.1.tgz#abc"',
      '',
      'left-pad@^1.3.0:',
      '  version "1.3.0"',
      '  dependencies:',
      '    version "9.9.9"',
      '',
      '"alias@npm:real-name@^4.0.0":',
      '  version "4.0.0"',
    ].join('\n');

    expect(names('yarn.lock', classic)).toEqual([
      '@scope/tool@2.0.1',
      'left-pad@1.3.0',
      'real-name@4.0.0',
    ]);
    expect(parseLockfile('yarn.lock', classic)[0]?.host).toBe('registry.yarnpkg.com');
  });

  it('reads Berry, and leaves out what is not from a registry', () => {
    const berry = [
      '__metadata:',
      '  version: 8',
      '',
      '"left-pad@npm:^1.3.0":',
      '  version: 1.3.0',
      '  resolution: "left-pad@npm:1.3.0"',
      '',
      '"alias@npm:real-name@^4.0.0":',
      '  version: 4.0.0',
      '  resolution: "real-name@npm:4.0.0"',
      '',
      '"app@workspace:.":',
      '  version: 0.0.0-use.local',
      '  resolution: "app@workspace:."',
      '',
      '"patched@patch:patched@npm%3A1.0.0#./p.patch":',
      '  version: 1.0.0',
      '  resolution: "patched@patch:patched@npm%3A1.0.0#./p.patch::version=1.0.0"',
    ].join('\n');

    expect(names('yarn.lock', berry)).toEqual(['left-pad@1.3.0', 'real-name@4.0.0']);
  });
});

describe('parseLockfile — pnpm-lock.yaml', () => {
  it('reads version 9 keys, with peers and quotes', () => {
    const v9 = [
      "lockfileVersion: '9.0'",
      'importers:',
      '  .:',
      '    dependencies:',
      '      left-pad:',
      '        specifier: ^1.3.0',
      'packages:',
      '  left-pad@1.3.0:',
      '    resolution: {integrity: sha512-x}',
      "  '@scope/tool@2.0.1':",
      '    resolution: {integrity: sha512-y}',
      'snapshots:',
      "  '@scope/tool@2.0.1(react@18.2.0)':",
      '    dependencies:',
      '      react: 18.2.0',
    ].join('\n');
    expect(names('pnpm-lock.yaml', v9)).toEqual(['@scope/tool@2.0.1', 'left-pad@1.3.0']);
  });

  it('reads version 6 and version 5 keys', () => {
    const older = [
      'packages:',
      '  /left-pad@1.3.0:',
      '    dev: false',
      '  /@scope/tool@2.0.1(react@18.2.0):',
      '    dev: false',
      '  /old-style/3.1.4:',
      '    dev: false',
      '  /@scope/older/1.0.0_react@17.0.2:',
      '    dev: false',
    ].join('\n');
    expect(names('pnpm-lock.yaml', older)).toEqual([
      '@scope/older@1.0.0',
      '@scope/tool@2.0.1',
      'left-pad@1.3.0',
      'old-style@3.1.4',
    ]);
  });
});

describe('parseLockfile — bun.lock', () => {
  it('reads one package to a line, trailing commas and all', () => {
    const bun = [
      '{',
      '  "lockfileVersion": 1,',
      '  "workspaces": { "": { "name": "app", "dependencies": { "left-pad": "^1.3.0", }, }, },',
      '  "packages": {',
      '    "left-pad": ["left-pad@1.3.0", "", {}, "sha512-x"],',
      '    "@scope/tool": ["@scope/tool@2.0.1", "", {}, "sha512-y"],',
      '    "local": ["local@workspace:packages/local"],',
      '  },',
      '}',
    ].join('\n');
    expect(names('bun.lock', bun)).toEqual(['@scope/tool@2.0.1', 'left-pad@1.3.0']);
  });
});

describe('isPublicPackage', () => {
  it('is true for the public registries and for a package with no origin', () => {
    expect(isPublicPackage({ name: 'a', version: '1.0.0' })).toBe(true);
    expect(
      isPublicPackage({ name: 'a', version: '1.0.0', host: 'registry.npmjs.org' }),
    ).toBe(true);
  });

  it('is false for anything resolved from another registry', () => {
    expect(
      isPublicPackage({ name: 'a', version: '1.0.0', host: 'npm.corp.example.test' }),
    ).toBe(false);
  });

  it('is false for a scope or a name the user called private', () => {
    const scopes = ['@acme', 'internal-tool'];
    expect(isPublicPackage({ name: '@acme/api', version: '1.0.0' }, scopes)).toBe(false);
    expect(isPublicPackage({ name: 'internal-tool', version: '1.0.0' }, scopes)).toBe(
      false,
    );
    expect(isPublicPackage({ name: '@acmeish/api', version: '1.0.0' }, scopes)).toBe(
      true,
    );
  });
});

describe('addedPackages', () => {
  it('is what the second list pins that the first did not', () => {
    const before = [{ name: 'a', version: '1.0.0' }];
    const after = [
      { name: 'a', version: '1.0.0' },
      { name: 'a', version: '1.0.1' },
      { name: 'b', version: '2.0.0' },
    ];
    expect(addedPackages(before, after)).toEqual([
      { name: 'a', version: '1.0.1' },
      { name: 'b', version: '2.0.0' },
    ]);
  });
});
