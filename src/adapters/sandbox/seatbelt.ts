import type { SandboxPlan } from '../../domain/os-sandbox.js';

/**
 * A {@link SandboxPlan} as a macOS Seatbelt profile, for `sandbox-exec`.
 *
 * Everything is allowed, then what the plan closes is denied: in a Seatbelt
 * profile the last matching rule wins, so the order below is the meaning.
 * Secrets come last — nothing above them can open one back up.
 *
 * Seatbelt matches a path *after* the kernel has resolved it, so a symlink to
 * a secret is a path to that secret and is refused the same. That is the
 * reason every path here must already be canonical (`realpath`): `/tmp` is not
 * a path the kernel ever sees, `/private/tmp` is.
 */
export const SANDBOX_EXEC = '/usr/bin/sandbox-exec';

/** The Mach services that hand keychain items to whoever asks. */
const KEYCHAIN_SERVICES: readonly string[] = [
  'com.apple.SecurityServer',
  'com.apple.securityd.xpc',
  'com.apple.security.agent',
  'com.apple.secd',
];

/** A path as a Seatbelt string literal. */
function quote(text: string): string {
  return `"${text.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

const subpaths = (paths: readonly string[]): string =>
  paths.map((path) => `(subpath ${quote(path)})`).join(' ');

/** A path no profile should carry: it could not be told from profile text. */
export function isProfilePath(path: string): boolean {
  // eslint-disable-next-line no-control-regex
  return path.startsWith('/') && !/[\u0000-\u001f\u007f]/.test(path);
}

/** The directories from each hidden path down to what is revealed inside it. */
function ancestorsInside(
  revealed: readonly string[],
  hidden: readonly string[],
): string[] {
  const found = new Set<string>();
  for (const path of revealed) {
    for (const top of hidden) {
      if (!path.startsWith(`${top}/`)) {
        continue;
      }
      let at = path.slice(0, path.lastIndexOf('/'));
      while (at.length >= top.length) {
        found.add(at);
        at = at.slice(0, at.lastIndexOf('/'));
      }
    }
  }
  return [...found].sort();
}

export function seatbeltProfile(plan: SandboxPlan): string {
  const lines: string[] = ['(version 1)', '(allow default)'];

  if (plan.network !== 'open') {
    // `hosts` is `loopback` to the kernel: the proxy that reaches the granted
    // hosts is on loopback, and it is the proxy that tells one host from another.
    lines.push('(deny network-outbound)');
    lines.push('(allow network-outbound (remote ip "localhost:*"))');
    // Unix sockets a program makes for itself, in the places it may write.
    if (plan.writable !== null && plan.writable.length > 0) {
      lines.push(`(allow network-outbound ${subpaths(plan.writable)})`);
    }
  }

  if (plan.writable !== null) {
    lines.push('(deny file-write*)');
    lines.push(`(allow file-write* (subpath "/dev") ${subpaths(plan.writable)})`.trim());
  }

  for (const path of plan.readOnly) {
    lines.push(`(deny file-write* (literal ${quote(path)}))`);
  }

  for (const path of plan.hidden) {
    lines.push(`(deny file-read* file-write* network-outbound (subpath ${quote(path)}))`);
  }
  // …and after those, what a grant named inside a hidden store: readable, and
  // the rest of the store still not.
  for (const path of plan.revealed) {
    lines.push(`(allow file-read* (subpath ${quote(path)}))`);
  }
  // A runtime resolves a path one directory at a time, asking what each is.
  // So the directories between a hidden path and what is revealed inside it
  // may be *named* — that they exist, not what is in them.
  const between = ancestorsInside(plan.revealed, plan.hidden);
  if (between.length > 0) {
    lines.push(
      `(allow file-read-metadata ${between.map((path) => `(literal ${quote(path)})`).join(' ')})`,
    );
  }
  if (plan.keychain) {
    lines.push(
      `(deny mach-lookup ${KEYCHAIN_SERVICES.map((name) => `(global-name ${quote(name)})`).join(' ')})`,
    );
  }
  return `${lines.join('\n')}\n`;
}

/** The command line that runs `command` under `plan`. */
export function seatbeltCommand(
  plan: SandboxPlan,
  command: string,
  args: readonly string[],
): { command: string; args: string[] } {
  return {
    command: SANDBOX_EXEC,
    args: ['-p', seatbeltProfile(plan), '--', command, ...args],
  };
}
