import { describe, it, expect } from 'vitest';
import {
  bubblewrapArgs,
  type PathKind,
} from '../../../src/adapters/sandbox/bubblewrap.js';
import {
  isProfilePath,
  seatbeltCommand,
  seatbeltProfile,
} from '../../../src/adapters/sandbox/seatbelt.js';
import type { SandboxPlan } from '../../../src/domain/os-sandbox.js';

const plan = (over: Partial<SandboxPlan> = {}): SandboxPlan => ({
  network: 'loopback',
  hidden: ['/Users/me/.ssh', '/Users/me/.npmrc'],
  keychain: true,
  writable: ['/Users/me/app', '/private/tmp'],
  readOnly: ['/Users/me/app/dephawk.config.js'],
  leftOpen: [],
  ...over,
});

describe('seatbeltProfile', () => {
  it('allows everything, then denies what the plan closes', () => {
    const lines = seatbeltProfile(plan()).trim().split('\n');

    expect(lines.slice(0, 2)).toEqual(['(version 1)', '(allow default)']);
    expect(lines).toContain('(deny network-outbound)');
    expect(lines).toContain('(allow network-outbound (remote ip "localhost:*"))');
    expect(lines).toContain('(deny file-write*)');
    expect(lines).toContain(
      '(allow file-write* (subpath "/dev") (subpath "/Users/me/app") (subpath "/private/tmp"))',
    );
    expect(lines).toContain(
      '(deny file-write* (literal "/Users/me/app/dephawk.config.js"))',
    );
    expect(lines).toContain(
      '(deny file-read* file-write* network-outbound (subpath "/Users/me/.ssh"))',
    );
  });

  it('puts the secrets after everything that allows, because the last rule wins', () => {
    const profile = seatbeltProfile(plan({ hidden: ['/Users/me/app/.secrets'] }));
    const lastAllow = profile.lastIndexOf('(allow ');
    expect(profile.indexOf('(subpath "/Users/me/app/.secrets")')).toBeGreaterThan(
      lastAllow,
    );
    expect(profile.indexOf('dephawk.config.js')).toBeGreaterThan(lastAllow);
  });

  it('refuses the keychain service only when the plan says so', () => {
    expect(seatbeltProfile(plan())).toContain('(global-name "com.apple.SecurityServer")');
    expect(seatbeltProfile(plan({ keychain: false }))).not.toContain('mach-lookup');
  });

  it('leaves the network and writes alone when the plan does', () => {
    const profile = seatbeltProfile(plan({ network: 'open', writable: null }));
    expect(profile).not.toContain('(deny network-outbound)');
    expect(profile).not.toContain('(deny file-write*)\n');
    // …and a secret store is still closed, to connections too.
    expect(profile).toContain('network-outbound (subpath "/Users/me/.ssh")');
  });

  it('writes a path as a string and nothing else', () => {
    const profile = seatbeltProfile(plan({ hidden: ['/x/a"b\\c) (allow default'] }));
    expect(profile).toContain('(subpath "/x/a\\"b\\\\c) (allow default")');
  });

  it('will not carry a path with control characters, or one that is not absolute', () => {
    expect(isProfilePath('/ok/path with spaces')).toBe(true);
    expect(isProfilePath('/bad\npath')).toBe(false);
    expect(isProfilePath('relative')).toBe(false);
  });

  it('runs the command after `--`, untouched', () => {
    const { command, args } = seatbeltCommand(plan(), 'npm', ['test', '--', '-p']);
    expect(command).toBe('/usr/bin/sandbox-exec');
    expect(args[0]).toBe('-p');
    expect(args.slice(2)).toEqual(['--', 'npm', 'test', '--', '-p']);
  });
});

describe('bubblewrapArgs', () => {
  const kinds: Record<string, PathKind> = {
    '/Users/me/app': 'directory',
    '/private/tmp': 'directory',
    '/Users/me/app/dephawk.config.js': 'file',
    '/Users/me/.ssh': 'directory',
    '/Users/me/.npmrc': 'file',
  };
  const kindOf = (path: string): PathKind => kinds[path] ?? 'missing';
  const pairs = (args: string[]): string => args.join(' ');

  it('makes everything read-only, then opens the writable places', () => {
    const args = pairs(bubblewrapArgs(plan(), { kindOf }));

    expect(args).toContain('--ro-bind / /');
    expect(args).toContain('--dev-bind /dev /dev');
    expect(args).toContain('--bind /Users/me/app /Users/me/app');
    expect(args).toContain('--bind /private/tmp /private/tmp');
    expect(args).toContain('--unshare-net');
    expect(args).toContain('--die-with-parent');
  });

  it('mounts an empty directory over a hidden one, and nothing over a hidden file', () => {
    const args = pairs(bubblewrapArgs(plan(), { kindOf }));
    expect(args).toContain('--tmpfs /Users/me/.ssh');
    expect(args).toContain('--ro-bind /dev/null /Users/me/.npmrc');
  });

  it('covers secrets last, and holds dephawk’s files read-only inside the project', () => {
    const args = bubblewrapArgs(plan(), { kindOf });
    const at = (flag: string, path: string): number =>
      args.findIndex((arg, index) => arg === flag && args[index + 1] === path);

    expect(at('--tmpfs', '/Users/me/.ssh')).toBeGreaterThan(
      at('--bind', '/Users/me/app'),
    );
    expect(at('--ro-bind', '/Users/me/app/dephawk.config.js')).toBeGreaterThan(
      at('--bind', '/Users/me/app'),
    );
  });

  it('skips what is not there: there is nothing to mount over', () => {
    const args = pairs(
      bubblewrapArgs(plan({ hidden: ['/Users/me/.aws'], writable: ['/nowhere'] }), {
        kindOf,
      }),
    );
    expect(args).not.toContain('/Users/me/.aws');
    expect(args).not.toContain('/nowhere');
  });

  it('keeps the network and a writable root when the plan leaves them', () => {
    const args = pairs(
      bubblewrapArgs(plan({ network: 'open', writable: null }), { kindOf }),
    );
    expect(args).not.toContain('--unshare-net');
    expect(args).toContain('--bind / /');
    expect(args).not.toContain('--ro-bind / /');
  });
});
