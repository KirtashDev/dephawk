import { describe, it, expect } from 'vitest';
import {
  addedPackages,
  isPublicPackage,
  parseLockfile,
  privateRegistries,
  readLockfile,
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

describe('readLockfile — whether there was anything to read', () => {
  const npm = JSON.stringify({
    lockfileVersion: 3,
    packages: { '': { name: 'app' }, 'node_modules/left-pad': { version: '1.3.0' } },
  });

  it('reads past a byte-order mark', () => {
    const read = readLockfile('package-lock.json', `\uFEFF${npm}`);

    expect(read.understood).toBe(true);
    expect(read.packages).toEqual([{ name: 'left-pad', version: '1.3.0' }]);
    expect(
      readLockfile('yarn.lock', '\uFEFFleft-pad@^1.3.0:\n  version "1.3.0"\n').packages,
    ).toHaveLength(1);
  });

  it('a project with no dependencies is understood, and empty', () => {
    for (const [file, text] of [
      ['package-lock.json', '{"lockfileVersion":3,"packages":{"":{"name":"app"}}}'],
      ['package-lock.json', '{"lockfileVersion":1}'],
      ['yarn.lock', '# yarn lockfile v1\n\n'],
      ['yarn.lock', '__metadata:\n  version: 8\n'],
      ['pnpm-lock.yaml', "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n"],
      ['bun.lock', '{\n  "lockfileVersion": 1,\n  "packages": {}\n}\n'],
    ] as const) {
      expect(readLockfile(file, text), `${file}: ${text}`).toEqual({
        packages: [],
        understood: true,
      });
    }
  });

  it('a file that is there and says nothing it can follow is not “no packages”', () => {
    for (const [file, text] of [
      ['package-lock.json', '{"lockfileVersion": 3, "packages": {'],
      ['package-lock.json', '[]'],
      ['package-lock.json', ''],
      // UTF-16, as a Windows editor may save it: every other byte is NUL.
      ['package-lock.json', Buffer.from(npm, 'utf16le').toString('utf8')],
      ['yarn.lock', 'this is: not\n    a lockfile:\n'],
      ['pnpm-lock.yaml', "lockfileVersion: '99.0'\n\npackages:\n\n  ? something new\n"],
      ['pnpm-lock.yaml', ''],
      ['bun.lock', '{ "packages": { "a": {"new": "shape"} } }'],
    ] as const) {
      expect(readLockfile(file, text).understood, `${file}: ${text.slice(0, 30)}`).toBe(
        false,
      );
    }
  });

  it('entries it cannot ask a feed about still count as read', () => {
    const read = readLockfile(
      'yarn.lock',
      '"x@git+https://example.test/x.git":\n  version "0.0.0"\n  resolved "git+https://example.test/x.git#abc"\n\n"y@github:a/b":\n  version "main"\n',
    );

    expect(read.understood).toBe(true);
  });
});

describe('privateRegistries — what the lockfile does not say, the settings do', () => {
  it('nothing is private where nothing is configured', () => {
    expect(privateRegistries([])).toEqual({ everything: false, scopes: {} });
    expect(privateRegistries(['registry=https://registry.npmjs.org/\n']).everything).toBe(
      false,
    );
  });

  it('a private default registry makes every package without a host private', () => {
    const registries = privateRegistries([
      'registry=https://npm.corp.example.test/\n//npm.corp.example.test/:_authToken=CANARY\n',
    ]);

    expect(registries.everything).toBe(true);
    // pnpm and Bun entries have no host: these are the ones that leaked.
    expect(
      isPublicPackage({ name: 'corp-internal', version: '1.0.0' }, [], registries),
    ).toBe(false);
    // The lockfile said where this one came from, and it is public.
    expect(
      isPublicPackage(
        { name: 'left-pad', version: '1.3.0', host: 'registry.npmjs.org' },
        [],
        registries,
      ),
    ).toBe(true);
  });

  it('a scope with a private registry is private, and only that scope', () => {
    const registries = privateRegistries([
      '@acme:registry=https://npm.pkg.example.test\n',
    ]);

    expect(isPublicPackage({ name: '@acme/api', version: '1.0.0' }, [], registries)).toBe(
      false,
    );
    expect(
      isPublicPackage({ name: '@other/api', version: '1.0.0' }, [], registries),
    ).toBe(true);
    expect(isPublicPackage({ name: 'left-pad', version: '1.3.0' }, [], registries)).toBe(
      true,
    );
  });

  it('a scope sent to the public registry stays public under a private default', () => {
    const registries = privateRegistries([
      'registry=https://npm.corp.example.test/\n@types:registry=https://registry.npmjs.org/\n',
    ]);

    expect(
      isPublicPackage({ name: '@types/node', version: '22.0.0' }, [], registries),
    ).toBe(true);
    expect(isPublicPackage({ name: 'anything', version: '1.0.0' }, [], registries)).toBe(
      false,
    );
  });

  it('reads Yarn Berry’s settings and the environment too', () => {
    const yarn = privateRegistries([
      'npmRegistryServer: "https://berry.corp.example.test"\nnpmScopes:\n  acme:\n    npmRegistryServer: "https://registry.npmjs.org"\n',
    ]);
    expect(yarn.everything).toBe(true);
    expect(yarn.scopes['@acme']).toBe(false);

    const env = privateRegistries([], {
      npm_config_registry: 'https://npm.corp.example.test/',
      'npm_config_@acme:registry': 'https://registry.npmjs.org/',
    });
    expect(env.everything).toBe(true);
    expect(env.scopes['@acme']).toBe(false);
  });

  it('the nearest setting wins: the project’s before the home directory’s', () => {
    const registries = privateRegistries([
      'registry=https://registry.npmjs.org/\n',
      'registry=https://npm.corp.example.test/\n',
    ]);

    expect(registries.everything).toBe(false);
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
