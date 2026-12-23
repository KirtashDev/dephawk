import { spawnSync } from 'node:child_process';
import type { ProcessCeiling } from '../domain/process-ceiling.js';

/**
 * Turns a {@link ProcessCeiling} into a runtime's own permission flags.
 *
 * dephawk decides per package, in JavaScript. A runtime's permission system
 * decides per process, in native code, where nothing a dependency does to the
 * JavaScript around it matters. Hardening puts the second under the first for
 * the classes the policy grants to nobody. See `docs/hardening.md`.
 */

/** A runtime version as `[major, minor]`. */
export type Version = readonly [number, number];

/** Parse `v22.13.1` (or `22.13.1`) into `[22, 13]`; null if it is not a version. */
export function parseVersion(text: string): Version | null {
  const match = /(\d+)\.(\d+)\.\d+/.exec(text);
  if (match === null) {
    return null;
  }
  return [Number(match[1]), Number(match[2])];
}

const atLeast = (version: Version, major: number, minor: number): boolean =>
  version[0] > major || (version[0] === major && version[1] >= minor);

/** The first Node whose permission model is stable and accepted in `NODE_OPTIONS`. */
export const NODE_PERMISSION_SINCE: Version = [22, 13];

/**
 * The `NODE_OPTIONS` fragment that applies `ceiling` to a Node of `version`,
 * or null when that Node has no stable permission model.
 *
 * The filesystem is left open at this layer: paths are decided per package
 * above it, and a process that cannot read its own `node_modules` does not
 * start. The network likewise, where Node gates it (25+).
 */
export function nodePermissionFlags(
  ceiling: ProcessCeiling,
  version: Version,
): string[] | null {
  if (!atLeast(version, NODE_PERMISSION_SINCE[0], NODE_PERMISSION_SINCE[1])) {
    return null;
  }
  const flags = ['--permission', '--allow-fs-read=*', '--allow-fs-write=*'];
  if (!ceiling.sealed.includes('spawn')) {
    flags.push('--allow-child-process', '--allow-worker');
  }
  if (!ceiling.sealed.includes('native')) {
    flags.push('--allow-addons', '--allow-wasi');
  }
  // Node 24 put the inspector behind the permission model; before that it is
  // not gated at this layer at all (dephawk still records it as `code.eval`).
  if (!ceiling.sealed.includes('inspector') && atLeast(version, 24, 0)) {
    flags.push('--allow-inspector');
  }
  if (atLeast(version, 25, 0)) {
    flags.push('--allow-net');
  }
  return flags;
}

/** `deno` subcommands that execute a module and accept permission flags. */
const DENO_RUNNERS: ReadonlySet<string> = new Set(['run', 'test', 'serve', 'bench']);

/**
 * The argv that applies `ceiling` to a top-level `deno` command: `--deny-*`
 * flags, which win over any `--allow-*` (and over `-A`) on the same line.
 * Deno has no flag for the inspector.
 */
export function withDenoCeiling(
  args: readonly string[],
  ceiling: ProcessCeiling,
): string[] {
  const sub = args[0];
  if (sub === undefined || !DENO_RUNNERS.has(sub)) {
    return [...args];
  }
  const deny: string[] = [];
  if (ceiling.sealed.includes('spawn')) {
    deny.push('--deny-run');
  }
  if (ceiling.sealed.includes('native')) {
    deny.push('--deny-ffi');
  }
  return [sub, ...deny.filter((flag) => !args.includes(flag)), ...args.slice(1)];
}

/** The basename of a command, without a Windows `.exe`. */
export function runtimeName(command: string): string {
  return (command.replace(/\\/g, '/').split('/').pop() ?? '').replace(/\.exe$/i, '');
}

/**
 * The version of the Node a command tree will run on: the command itself when
 * it is `node`, otherwise the `node` on the `PATH` (what `npm`, `npx` or a
 * script with a shebang will start). Null when there is none to ask.
 */
export function probeNodeVersion(
  command: string,
  env: NodeJS.ProcessEnv,
): Version | null {
  const binary = runtimeName(command) === 'node' ? command : 'node';
  try {
    // Asked with a clean `NODE_OPTIONS`: the flags being decided here must not
    // be what makes the question fail.
    const { NODE_OPTIONS: _dropped, ...clean } = env;
    const result = spawnSync(binary, ['--version'], {
      encoding: 'utf8',
      env: clean,
      timeout: 10_000,
    });
    return result.status === 0 ? parseVersion(result.stdout) : null;
  } catch {
    return null;
  }
}
