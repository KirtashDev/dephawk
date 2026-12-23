import { spawnSync } from 'node:child_process';
import { existsSync, realpathSync, statSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { bubblewrapCommand, type PathKind } from '../adapters/sandbox/bubblewrap.js';
import {
  isProfilePath,
  SANDBOX_EXEC,
  seatbeltCommand,
} from '../adapters/sandbox/seatbelt.js';
import {
  planSandbox,
  type SandboxKeep,
  type SandboxPlan,
  type SandboxPlatform,
} from '../domain/os-sandbox.js';
import type { Policy } from '../domain/policy.js';

/**
 * `--sandbox`: run the monitored command inside an operating-system sandbox
 * whose rules come from the policy — `sandbox-exec` on macOS, `bwrap` on
 * Linux. This is where the plan meets the machine: paths are made canonical,
 * the tool is checked to work *here*, and the command line is built.
 *
 * It never falls back. If the sandbox cannot be made, the answer is an error:
 * a run the user asked to be confined must not quietly go ahead unconfined.
 */
export interface SandboxRequest {
  readonly policy: Policy;
  readonly command: string;
  readonly args: readonly string[];
  readonly env: NodeJS.ProcessEnv;
  readonly cwd: string;
  readonly install: boolean;
  readonly keep: readonly SandboxKeep[];
  readonly readable: readonly string[];
  readonly writable: readonly string[];
  readonly protect: readonly string[];
  /** `--sandbox-connect`: hosts, and hosts pinned to an address. */
  readonly connect?: readonly string[];
  readonly pins?: Readonly<Record<string, string>>;
  /** The hosts an install downloads from. */
  readonly registries?: readonly string[];
  /** Linux, with hosts granted: the bridge to run in front of the command. */
  readonly inner?: readonly string[];
  /**
   * The home directory whose stores are hidden, when it is not the one in
   * `env` — a detonation runs with a decoy `HOME` and hides the real one.
   */
  readonly home?: string;
  /** The temporary directories left writable; the machine's own by default. */
  readonly temp?: readonly string[];
  /** More to hide whole, and what stays readable inside it. */
  readonly hide?: readonly string[];
  readonly reveal?: readonly string[];
}

export type Sandboxed =
  | {
      readonly ok: true;
      readonly command: string;
      readonly args: string[];
      readonly plan: SandboxPlan;
      /** The tool doing the confining, for the notice. */
      readonly tool: string;
      /** The environment to run with: the caller's, less what cannot work. */
      readonly env: NodeJS.ProcessEnv;
      /** Things changed that the user should hear about. */
      readonly notes: readonly string[];
    }
  | { readonly ok: false; readonly reason: string };

/** The path the kernel will see: symlinks resolved, when there is anything there. */
function canonical(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    return path;
  }
}

const unique = (paths: readonly string[]): string[] => [...new Set(paths)];

function kindOf(path: string): PathKind {
  try {
    return statSync(path).isDirectory() ? 'directory' : 'file';
  } catch {
    return 'missing';
  }
}

function worksHere(command: string, args: readonly string[]): string | null {
  const result = spawnSync(command, args, { encoding: 'utf8', timeout: 15_000 });
  if (result.error !== undefined) {
    return result.error.message;
  }
  if (result.status !== 0) {
    const said = (result.stderr || '').trim().split('\n').pop() ?? '';
    return said.length > 0 ? said : `exit ${String(result.status)}`;
  }
  return null;
}

/**
 * Node can be told to trust the operating system's certificate store
 * (`NODE_USE_SYSTEM_CA`, `--use-system-ca`). On macOS that store is the
 * keychain. With the keychain closed there is nothing to read — Node 24 comes
 * back with no system certificates, and Node 22 aborts at start-up with
 * `SecItemCopyMatching failed`. So the request is withdrawn, and said: the
 * bundled certificates still apply, and whoever needs the system ones (a
 * corporate proxy's root) keeps the keychain open with `--sandbox-read`.
 */
export function withoutSystemCa(env: NodeJS.ProcessEnv): {
  env: NodeJS.ProcessEnv;
  dropped: string[];
} {
  const next = { ...env };
  const dropped: string[] = [];
  if (next['NODE_USE_SYSTEM_CA'] !== undefined) {
    delete next['NODE_USE_SYSTEM_CA'];
    dropped.push('NODE_USE_SYSTEM_CA');
  }
  const options = next['NODE_OPTIONS'];
  if (options !== undefined && /(^|\s)--use-system-ca(?=\s|$)/.test(options)) {
    next['NODE_OPTIONS'] = options.replace(/(^|\s+)--use-system-ca(?=\s|$)/g, '').trim();
    dropped.push('--use-system-ca');
  }
  return { env: next, dropped };
}

export function sandboxPlatform(): SandboxPlatform | null {
  return process.platform === 'darwin' || process.platform === 'linux'
    ? process.platform
    : null;
}

/**
 * What the sandbox for this request will allow — worked out before it is made,
 * because a plan that lets hosts through needs the proxy started first.
 */
export function sandboxPlanFor(
  request: SandboxRequest,
  platform: SandboxPlatform,
): SandboxPlan {
  const home = canonical(request.home ?? request.env['HOME'] ?? homedir());
  return planSandbox({
    policy: request.policy,
    platform,
    home,
    cwd: canonical(request.cwd),
    temp: unique(
      (request.temp ?? [tmpdir(), '/tmp', '/var/tmp']).filter(existsSync).map(canonical),
    ),
    ...(typeof process.getuid === 'function' ? { uid: process.getuid() } : {}),
    env: request.env,
    install: request.install,
    keep: request.keep,
    readable: request.readable.map(canonical),
    writable: request.writable.map(canonical),
    protect: request.protect.map(canonical),
    ...(request.connect === undefined ? {} : { connect: request.connect }),
    ...(request.pins === undefined ? {} : { pins: request.pins }),
    ...(request.registries === undefined ? {} : { registries: request.registries }),
    ...(request.hide === undefined ? {} : { hide: request.hide.map(canonical) }),
    ...(request.reveal === undefined ? {} : { reveal: request.reveal.map(canonical) }),
  });
}

export function sandboxCommand(request: SandboxRequest): Sandboxed {
  const platform = sandboxPlatform();
  if (platform === null) {
    return {
      ok: false,
      reason: `--sandbox needs sandbox-exec (macOS) or bwrap (Linux); there is neither on ${process.platform}`,
    };
  }

  const plan = sandboxPlanFor(request, platform);
  // A store reached through a symlink is, to the kernel, wherever it points.
  const resolved: SandboxPlan = {
    ...plan,
    hidden: unique(plan.hidden.flatMap((path) => [path, canonical(path)])),
    revealed: unique(plan.revealed.flatMap((path) => [path, canonical(path)])),
    writable: plan.writable === null ? null : unique(plan.writable.map(canonical)),
  };

  const paths = [
    ...resolved.hidden,
    ...resolved.revealed,
    ...(resolved.writable ?? []),
    ...resolved.readOnly,
  ];
  const odd = paths.find((path) => !isProfilePath(path));
  if (odd !== undefined) {
    return {
      ok: false,
      reason: '--sandbox cannot describe a path with control characters in it',
    };
  }

  if (platform === 'darwin') {
    const broken = !existsSync(SANDBOX_EXEC)
      ? 'it is not installed'
      : worksHere(SANDBOX_EXEC, ['-p', '(version 1)(allow default)', '/usr/bin/true']);
    if (broken !== null) {
      return {
        ok: false,
        reason: `--sandbox: sandbox-exec cannot make a sandbox here (${broken}). A process that is already sandboxed cannot make another.`,
      };
    }
    const trust = resolved.keychain
      ? withoutSystemCa(request.env)
      : { env: request.env, dropped: [] };
    const made = seatbeltCommand(resolved, request.command, request.args);
    // The profile for *this* run, tried on a program that does nothing: a
    // profile the system will not take is found out here, with its reason,
    // and not as a command that mysteriously failed to start.
    const refused = worksHere(SANDBOX_EXEC, ['-p', made.args[1] ?? '', '/usr/bin/true']);
    if (refused !== null) {
      return {
        ok: false,
        reason: `--sandbox: sandbox-exec did not accept the rules for this run (${refused})`,
      };
    }
    return {
      ok: true,
      ...made,
      plan: resolved,
      tool: 'sandbox-exec',
      env: trust.env,
      notes: trust.dropped.map(
        (name) =>
          `${name} withdrawn: the system certificate store is the keychain, which is hidden (--sandbox-read ~/Library/Keychains keeps both)`,
      ),
    };
  }

  const broken = worksHere('bwrap', ['--ro-bind', '/', '/', 'true']);
  if (broken !== null) {
    return {
      ok: false,
      reason:
        `--sandbox: bwrap cannot make a sandbox here (${broken}). ` +
        'It needs bubblewrap installed and unprivileged user namespaces allowed ' +
        '(docs/hardening.md).',
    };
  }
  // bubblewrap mounts over what exists; a symlink is covered at what it points to.
  const mounted: SandboxPlan = {
    ...resolved,
    hidden: unique(plan.hidden.map(canonical)),
    revealed: unique(plan.revealed.map(canonical)),
  };
  // A process namespace of its own, where the kernel gives one: inside most
  // containers `/proc` cannot be mounted again, and the sandbox is still worth
  // having without it — said, not hidden.
  const processNamespace =
    worksHere('bwrap', [
      '--unshare-pid',
      '--ro-bind',
      '/',
      '/',
      '--proc',
      '/proc',
      'true',
    ]) === null;
  return {
    ok: true,
    ...bubblewrapCommand(mounted, request.command, request.args, {
      kindOf,
      processNamespace,
      ...(request.inner === undefined ? {} : { inner: request.inner }),
    }),
    plan: mounted,
    tool: 'bwrap',
    env: request.env,
    notes: processNamespace
      ? []
      : [
          'no process namespace here: other processes are visible in /proc, and through one of them so is what it can read',
        ],
  };
}

/** `/Users/me/.ssh` as `~/.ssh`. */
function networkLine(plan: SandboxPlan): string {
  if (plan.network === 'open') {
    return 'open';
  }
  if (plan.network === 'loopback') {
    return 'loopback only';
  }
  const names = [
    ...plan.egress.hosts,
    ...Object.entries(plan.egress.pins).map(([name, address]) => `${name}=${address}`),
  ];
  const shown = names.slice(0, 5).join(', ');
  const more = names.length > 5 ? `, +${String(names.length - 5)}` : '';
  return `loopback, and only ${shown}${more} — through dephawk's proxy, by name`;
}

function short(path: string, home: string): string {
  return path === home
    ? '~'
    : path.startsWith(`${home}/`)
      ? `~/${path.slice(home.length + 1)}`
      : path;
}

/** What the sandbox does, in the few lines printed before the run. */
export function sandboxNotice(sandboxed: Sandboxed & { ok: true }, home: string): string {
  const { plan, tool } = sandboxed;
  const canonicalHome = canonical(home);
  // A store and what it is a symlink to are one store.
  const existing = unique(plan.hidden.filter((path) => existsSync(path)).map(canonical));
  const named = existing.slice(0, 4).map((path) => short(path, canonicalHome));
  const more =
    existing.length > named.length ? `, +${String(existing.length - named.length)}` : '';
  const lines = [
    `dephawk: sandboxed by the OS (${tool}) — the whole process tree, your own code included:`,
    `           network  ${networkLine(plan)}`,
    `           secrets  ${String(existing.length)} credential store${existing.length === 1 ? '' : 's'} hidden${named.length > 0 ? ` (${named.join(', ')}${more})` : ''}${plan.keychain ? ', and the keychain' : ''}`,
    `           writes   ${
      plan.writable === null
        ? 'anywhere'
        : `only ${plan.writable
            .slice(0, 3)
            .map((path) => short(path, canonicalHome))
            .join(
              ', ',
            )}${plan.writable.length > 3 ? `, +${String(plan.writable.length - 3)}` : ''}`
    }`,
  ];
  for (const open of plan.leftOpen) {
    lines.push(
      `           left open: ${short(open.what, canonicalHome)} — ${open.because}`,
    );
  }
  for (const part of plan.narrowed) {
    lines.push(`           in part: ${part.what} — ${part.because}`);
  }
  for (const note of sandboxed.notes) {
    lines.push(`           note: ${note}`);
  }
  lines.push(
    '           --sandbox-keep network,writes · --sandbox-read <path> · --sandbox-write <path> · --sandbox-connect <host>',
  );
  return `${lines.join('\n')}\n`;
}
