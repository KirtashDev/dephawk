import type { SandboxPlan } from '../../domain/os-sandbox.js';

/**
 * A {@link SandboxPlan} as a bubblewrap (`bwrap`) command line, for Linux.
 *
 * bubblewrap builds a mount namespace: the process sees the filesystem as it
 * is described here and no other way. So a hidden directory is not "refused" —
 * an empty one is mounted over it, and what was there has no path. Mounts are
 * made in order and later ones cover earlier ones, so secrets come last.
 *
 * It can only cover what exists: there is nothing to mount over a path that is
 * not there. That is harmless for reading (there is nothing to read) and, with
 * writes confined, for writing too (the directory it would be made in is
 * read-only).
 */
export type PathKind = 'directory' | 'file' | 'missing';

export interface BubblewrapOptions {
  /** What a path is on this machine — a socket or a device is a `file`. */
  readonly kindOf: (path: string) => PathKind;
  /**
   * A command line to run *inside* the sandbox in front of the user's: the
   * bridge that carries the sandbox's loopback to the proxy's socket.
   */
  readonly inner?: readonly string[];
  /**
   * Give the sandbox a process namespace of its own, where this kernel allows
   * one. Without it `/proc/<pid>/root` of a process outside is a way to every
   * file that process can see — the hidden ones included.
   */
  readonly processNamespace?: boolean;
}

export function bubblewrapArgs(plan: SandboxPlan, options: BubblewrapOptions): string[] {
  const args: string[] = ['--die-with-parent'];

  if (plan.network !== 'open') {
    // A network namespace of its own: a loopback interface, and nothing else.
    // Under `hosts` the one way out is a unix socket — a file, which a network
    // namespace does not cut off — that dephawk's proxy listens on outside.
    args.push('--unshare-net');
  }

  args.push(plan.writable === null ? '--bind' : '--ro-bind', '/', '/');
  // Devices stay devices: a read-only bind would not stop writes to them
  // anyway, and would break the ones that are directories (`/dev/shm`).
  args.push('--dev-bind', '/dev', '/dev');
  if (options.processNamespace === true) {
    args.push('--unshare-pid', '--proc', '/proc');
  }

  for (const path of plan.writable ?? []) {
    if (options.kindOf(path) !== 'missing') {
      args.push('--bind', path, path);
    }
  }
  for (const path of plan.readOnly) {
    if (options.kindOf(path) !== 'missing') {
      args.push('--ro-bind', path, path);
    }
  }
  for (const path of plan.hidden) {
    const kind = options.kindOf(path);
    if (kind === 'directory') {
      args.push('--tmpfs', path);
    } else if (kind === 'file') {
      args.push('--ro-bind', '/dev/null', path);
    }
  }
  // Mounted back over the empty directory: what a grant named inside it.
  for (const path of plan.revealed) {
    if (options.kindOf(path) !== 'missing') {
      args.push('--ro-bind', path, path);
    }
  }
  return args;
}

/** The command line that runs `command` under `plan`. */
export function bubblewrapCommand(
  plan: SandboxPlan,
  command: string,
  args: readonly string[],
  options: BubblewrapOptions,
): { command: string; args: string[] } {
  return {
    command: 'bwrap',
    args: [
      ...bubblewrapArgs(plan, options),
      '--',
      ...(options.inner ?? []),
      command,
      ...args,
    ],
  };
}
