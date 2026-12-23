import type { Policy } from './policy.js';

/**
 * What can be withheld from a whole process, in dephawk's own vocabulary.
 *
 * - `spawn` — starting another program: child processes, and worker threads
 *   (which dephawk records as the same capability).
 * - `native` — code dephawk cannot see into: native addons, and WASI.
 * - `inspector` — attaching a debugger to the running process.
 */
export const SEALABLE = ['spawn', 'native', 'inspector'] as const;
export type Sealable = (typeof SEALABLE)[number];

export function isSealable(value: string): value is Sealable {
  return (SEALABLE as readonly string[]).includes(value);
}

/** The classes of capability a hardened run withholds from the whole process. */
export interface ProcessCeiling {
  readonly sealed: readonly Sealable[];
}

/**
 * Derive a process-wide ceiling from a policy: what it grants to **no**
 * package, nor to packages in general.
 *
 * Policy is per package, and a runtime's own permission system is per process
 * — it cannot tell one caller from another. So the only thing policy can say to
 * it is what *nobody* was given. A class granted to a single package stays
 * available to the whole process at this layer, and is still decided per
 * package by dephawk above it.
 *
 * The application's own code is not asked, and is sealed with everything else:
 * that is the point of a ceiling, and the reason it is opt-in. `keep` names
 * what the application itself needs.
 *
 * The inspector is granted by no policy — dephawk has no rule that allows one
 * to a package — so it is sealed unless kept.
 */
export function processCeiling(
  policy: Policy,
  keep: readonly Sealable[] = [],
): ProcessCeiling {
  const everyone = [policy.default, ...Object.values(policy.packages)];
  const granted = (key: 'spawn' | 'native'): boolean =>
    everyone.some((rules) => rules[key] === true);

  const sealed: Sealable[] = [];
  if (!granted('spawn') && !keep.includes('spawn')) {
    sealed.push('spawn');
  }
  if (!granted('native') && !keep.includes('native')) {
    sealed.push('native');
  }
  if (!keep.includes('inspector')) {
    sealed.push('inspector');
  }
  return { sealed };
}

/** A phrase for each sealed class, for the line a hardened run prints. */
export const SEALED_LABEL: Readonly<Record<Sealable, string>> = {
  spawn: 'child processes and workers',
  native: 'native addons and WASI',
  inspector: 'the inspector',
};
