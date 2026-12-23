import { describe, it, expect } from 'vitest';
import {
  bubblewrapArgs,
  bubblewrapCommand,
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
  egress: { hosts: [], pins: {} },
  hidden: ['/Users/me/.ssh', '/Users/me/.npmrc'],
  revealed: [],
  keychain: true,
  writable: ['/Users/me/app', '/private/tmp'],
  readOnly: ['/Users/me/app/dephawk.config.js'],
  leftOpen: [],
  narrowed: [],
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

describe('macOS: reaching what is revealed inside what is hidden', () => {
  it('lets the directories on the way be named, and nothing else about them', () => {
    const profile = seatbeltProfile(
      plan({
        hidden: ['/Users/me', '/Users/me/.ssh'],
        revealed: ['/Users/me/tools/dephawk/dist', '/Users/me/.ssh/known_hosts'],
      }),
    );
    const lines = profile.trim().split('\n');
    const metadata = lines.find((line) => line.startsWith('(allow file-read-metadata'));
    expect(metadata).toBe(
      '(allow file-read-metadata (literal "/Users/me") (literal "/Users/me/.ssh") ' +
        '(literal "/Users/me/tools") (literal "/Users/me/tools/dephawk"))',
    );
    // Named, not listed: nothing opens the directory's contents.
    expect(profile).not.toContain('(allow file-read* (subpath "/Users/me"))');
    expect(profile).not.toContain('(allow file-read-data');
    expect(lines.indexOf(metadata ?? '')).toBeGreaterThan(
      lines.findIndex((line) => line.includes('(subpath "/Users/me")')),
    );
  });

  it('says nothing more when nothing is revealed', () => {
    expect(seatbeltProfile(plan({ hidden: ['/Users/me/.ssh'] }))).not.toContain(
      'file-read-metadata',
    );
  });

  it('does not take one directory for another that starts the same', () => {
    const profile = seatbeltProfile(
      plan({ hidden: ['/Users/me'], revealed: ['/Users/me-too/dist'] }),
    );
    expect(profile).not.toContain('file-read-metadata');
  });
});

describe('what a grant names inside a hidden store', () => {
  const partly = plan({ revealed: ['/Users/me/.ssh/known_hosts'] });

  it('macOS: is allowed after the store is denied, because the last rule wins', () => {
    const lines = seatbeltProfile(partly).trim().split('\n');
    const denied = lines.findIndex((line) => line.includes('(subpath "/Users/me/.ssh")'));
    const allowed = lines.indexOf(
      '(allow file-read* (subpath "/Users/me/.ssh/known_hosts"))',
    );

    expect(denied).toBeGreaterThan(-1);
    expect(allowed).toBeGreaterThan(denied);
    // Readable, and no more than that.
    expect(lines.join('\n')).not.toContain('(allow file-write* (subpath "/Users/me/.ssh');
  });

  it('Linux: is mounted back, read-only, over the empty directory', () => {
    const args = bubblewrapArgs(partly, {
      kindOf: (path) =>
        path.endsWith('known_hosts') || path.endsWith('.npmrc') ? 'file' : 'directory',
    });
    const emptied = args.findIndex(
      (arg, index) => arg === '--tmpfs' && args[index + 1] === '/Users/me/.ssh',
    );
    const back = args.findIndex(
      (arg, index) =>
        arg === '--ro-bind' &&
        args[index + 1] === '/Users/me/.ssh/known_hosts' &&
        args[index + 2] === '/Users/me/.ssh/known_hosts',
    );

    expect(emptied).toBeGreaterThan(-1);
    expect(back).toBeGreaterThan(emptied);
  });

  it('Linux: is not mounted when it is not there', () => {
    const args = bubblewrapArgs(partly, {
      kindOf: (path) => (path.endsWith('known_hosts') ? 'missing' : 'directory'),
    });

    expect(args.join(' ')).not.toContain('known_hosts');
  });
});

describe('a process namespace of its own', () => {
  it('is asked for only where the kernel gives one', () => {
    const withOne = bubblewrapArgs(plan(), {
      kindOf: () => 'directory',
      processNamespace: true,
    });
    const without = bubblewrapArgs(plan(), { kindOf: () => 'directory' });

    expect(withOne).toContain('--unshare-pid');
    // A /proc of the sandbox's own, mounted after the root it sits on.
    expect(withOne.indexOf('--proc')).toBeGreaterThan(withOne.indexOf('--ro-bind'));
    expect(withOne[withOne.indexOf('--proc') + 1]).toBe('/proc');
    expect(without).not.toContain('--unshare-pid');
    expect(without).not.toContain('--proc');
  });
});

describe('a plan that lets hosts through', () => {
  const hosts = plan({
    network: 'hosts',
    egress: { hosts: ['api.example.test'], pins: {} },
  });

  it('is closed to the kernel exactly as loopback is: the proxy tells hosts apart', () => {
    expect(seatbeltProfile(hosts)).toBe(seatbeltProfile(plan()));
    expect(bubblewrapArgs(hosts, { kindOf: () => 'directory' })).toEqual(
      bubblewrapArgs(plan(), { kindOf: () => 'directory' }),
    );
    expect(bubblewrapArgs(hosts, { kindOf: () => 'directory' })).toContain(
      '--unshare-net',
    );
  });

  it('on Linux, runs the bridge inside the sandbox, in front of the command', () => {
    const { args } = bubblewrapCommand(hosts, 'npm', ['ci'], {
      kindOf: () => 'missing',
      inner: [
        '/usr/bin/node',
        '/opt/dephawk/egress-bridge.js',
        '/tmp/x/proxy.sock',
        '--',
      ],
    });

    expect(args.slice(args.indexOf('--'))).toEqual([
      '--',
      '/usr/bin/node',
      '/opt/dephawk/egress-bridge.js',
      '/tmp/x/proxy.sock',
      '--',
      'npm',
      'ci',
    ]);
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
