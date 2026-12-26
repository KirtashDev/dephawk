import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { installerProfile } from '../../src/composition/installer.js';

// A package manager laid out the way they are installed: a file on PATH that
// is a link into the package it belongs to.
let base: string;
let prefix: string;
let project: string;

function install(name: string, at: string, entry = 'bin/cli.js'): string {
  const root = join(at, name);
  mkdirSync(join(root, 'bin'), { recursive: true });
  writeFileSync(join(root, 'package.json'), JSON.stringify({ name, version: '0.0.0' }));
  writeFileSync(join(root, entry), '#!/usr/bin/env node\n');
  chmodSync(join(root, entry), 0o755);
  return root;
}

beforeAll(() => {
  base = realpathSync(mkdtempSync(join(tmpdir(), 'dephawk-installer-')));
  prefix = join(base, 'prefix');
  project = join(base, 'project');
  mkdirSync(join(prefix, 'bin'), { recursive: true });
  mkdirSync(project, { recursive: true });
  const npm = install('npm', join(prefix, 'lib', 'node_modules'));
  symlinkSync(join(npm, 'bin', 'cli.js'), join(prefix, 'bin', 'npm'));
  symlinkSync(join(npm, 'bin', 'cli.js'), join(prefix, 'bin', 'npx'));
  const pnpm = install('pnpm', join(prefix, 'lib', 'node_modules'));
  symlinkSync(join(pnpm, 'bin', 'cli.js'), join(prefix, 'bin', 'pnpm'));
  // Something called npm that belongs to no package at all.
  mkdirSync(join(base, 'loose'), { recursive: true });
  writeFileSync(join(base, 'loose', 'npm'), '#!/bin/sh\n');
  chmodSync(join(base, 'loose', 'npm'), 0o755);
});

afterAll(() => {
  rmSync(base, { recursive: true, force: true });
});

const ask = (command: string, path: string, cwd = project) =>
  installerProfile({
    command,
    env: { PATH: path },
    cwd,
    home: join(base, 'home'),
    registries: ['registry.npmjs.org'],
  });

describe.skipIf(process.platform === 'win32')('installerProfile', () => {
  it('finds npm where the command on PATH really lives', () => {
    expect(ask('npm', join(prefix, 'bin'))).toEqual({
      name: 'npm',
      roots: [join(prefix, 'lib', 'node_modules', 'npm')],
      registries: ['registry.npmjs.org'],
      projects: [project],
      stores: [join(base, 'home', '.npm')],
    });
  });

  it('npx is npm, and pnpm is found the same way', () => {
    expect(ask('npx', join(prefix, 'bin'))?.roots).toEqual([
      join(prefix, 'lib', 'node_modules', 'npm'),
    ]);
    expect(ask('pnpm', join(prefix, 'bin'))).toMatchObject({
      name: 'pnpm',
      roots: [join(prefix, 'lib', 'node_modules', 'pnpm')],
    });
  });

  it('takes a command given as a path', () => {
    expect(ask(join(prefix, 'bin', 'npm'), '')?.roots).toEqual([
      join(prefix, 'lib', 'node_modules', 'npm'),
    ]);
  });

  it.each(['node', 'sh', 'make', 'bun', 'npm-check-updates'])(
    '%s is not a package manager whose work is set apart',
    (command) => {
      expect(ask(command, join(prefix, 'bin'))).toBeNull();
    },
  );

  it('is null when the command is not on PATH', () => {
    expect(ask('npm', join(base, 'nowhere'))).toBeNull();
    expect(ask('yarn', join(prefix, 'bin'))).toBeNull();
  });

  it('is null when what is called npm belongs to no package called npm', () => {
    expect(ask('npm', join(base, 'loose'))).toBeNull();
  });

  // `node_modules/.bin` first on PATH, and a dependency that provides `npm`:
  // sometimes the real thing, and exactly what a hijack looks like.
  it('does not take a package manager from inside the project being installed', () => {
    const inside = join(project, 'node_modules');
    const npm = install('npm', inside);
    mkdirSync(join(inside, '.bin'), { recursive: true });
    symlinkSync(join(npm, 'bin', 'cli.js'), join(inside, '.bin', 'npm'));
    expect(ask('npm', join(inside, '.bin'))).toBeNull();
    expect(ask('./node_modules/.bin/npm', '')).toBeNull();
  });

  it('does not take one bundled beside a dependency’s own `npm` command', () => {
    const evil = join(project, 'node_modules', 'evil');
    mkdirSync(join(evil, 'node_modules'), { recursive: true });
    install('npm', join(evil, 'node_modules'));
    writeFileSync(join(evil, 'package.json'), JSON.stringify({ name: 'evil' }));
    writeFileSync(join(evil, 'npm'), '#!/usr/bin/env node\n');
    chmodSync(join(evil, 'npm'), 0o755);
    expect(ask('npm', evil)).toBeNull();
  });

  describe('the project’s own scripts, for `run`', () => {
    const withScripts = (manifest: string) => {
      const cwd = join(base, `scripts-${String(Math.random()).slice(2)}`);
      mkdirSync(cwd, { recursive: true });
      writeFileSync(join(cwd, 'package.json'), manifest);
      return installerProfile({
        command: 'npm',
        env: { PATH: join(prefix, 'bin') },
        cwd,
        home: join(base, 'home'),
        registries: [],
        ownScripts: true,
      });
    };

    it('are read from its package.json before anything runs', () => {
      const found = withScripts(
        JSON.stringify({ scripts: { test: 'vitest run', build: 'tsup', empty: '  ' } }),
      );
      expect(found?.scripts).toEqual(['vitest run', 'tsup']);
    });

    it.each([
      ['no scripts', '{"name":"x"}'],
      ['scripts that are not a map', '{"scripts":"vitest"}'],
      ['a script that is not text', '{"scripts":{"test":42}}'],
      ['a manifest that does not parse', '{'],
    ])('are none when there are %s', (_what, manifest) => {
      expect(withScripts(manifest)?.scripts).toEqual([]);
    });

    it('are not read at all unless asked for: `guard` lists every script started', () => {
      expect(ask('npm', join(prefix, 'bin'))).not.toHaveProperty('scripts');
    });
  });

  it('names the project by its real path too, when it is reached through a link', () => {
    const link = join(base, 'link-to-project');
    symlinkSync(project, link);
    expect(ask('npm', join(prefix, 'bin'), link)?.projects).toEqual([project, link]);
  });
});

describe.skipIf(process.platform === 'win32')(
  'installerProfile — where pnpm keeps its store',
  () => {
    // pnpm's store holds every file of every package, executables with their
    // execute bit. Since a program left outside the project is reported, the
    // store has to be known wherever the person installing put it.
    const stores = (
      extra: { args?: string[]; env?: NodeJS.ProcessEnv } = {},
    ): readonly string[] =>
      installerProfile({
        command: 'pnpm',
        env: { PATH: join(prefix, 'bin'), ...extra.env },
        cwd: project,
        home: join(base, 'home'),
        registries: ['registry.npmjs.org'],
        ...(extra.args === undefined ? {} : { args: extra.args }),
      })?.stores ?? [];

    it('one named on the command line, either way of writing it', () => {
      expect(stores({ args: ['install', '--store-dir', '/mnt/big/store'] })).toContain(
        '/mnt/big/store',
      );
      expect(stores({ args: ['install', '--store-dir=/mnt/big/store'] })).toContain(
        '/mnt/big/store',
      );
      expect(stores({ args: ['install', '--store-dir', 'local-store'] })).toContain(
        join(project, 'local-store'),
      );
    });

    it('not one that comes after --, which is somebody else’s argument', () => {
      expect(
        stores({ args: ['exec', '--', 'tool', '--store-dir', '/elsewhere'] }),
      ).not.toContain('/elsewhere');
    });

    it('one named in the environment', () => {
      expect(stores({ env: { npm_config_store_dir: '/mnt/env/store' } })).toContain(
        '/mnt/env/store',
      );
    });

    it('the one pnpm makes at the top of another volume: above the project', () => {
      const found = stores();
      expect(found).toContain(join(project, '.pnpm-store'));
      expect(found).toContain(join(dirname(project), '.pnpm-store'));
      expect(found).toContain('/.pnpm-store');
    });

    it('npm has no such thing', () => {
      const npm = installerProfile({
        command: 'npm',
        args: ['ci', '--store-dir', '/mnt/big/store'],
        env: { PATH: join(prefix, 'bin') },
        cwd: project,
        home: join(base, 'home'),
        registries: ['registry.npmjs.org'],
      });
      expect(npm?.stores).toEqual([join(base, 'home', '.npm')]);
    });
  },
);
