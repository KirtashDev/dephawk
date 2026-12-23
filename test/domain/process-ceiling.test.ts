import { describe, it, expect } from 'vitest';
import { isSealable, processCeiling } from '../../src/domain/process-ceiling.js';
import type { PackagePolicy, Policy } from '../../src/domain/policy.js';

const policy = (
  packages: Record<string, PackagePolicy> = {},
  fallback: PackagePolicy = {},
): Policy => ({ mode: 'observe', default: fallback, packages });

describe('processCeiling', () => {
  it('seals what the policy grants to nobody', () => {
    expect(
      processCeiling(policy({ chalk: {}, got: { net: { connect: ['*'] } } })).sealed,
    ).toEqual(['spawn', 'native', 'inspector']);
  });

  it('leaves a class open to the process when one package is granted it', () => {
    // The runtime cannot tell callers apart: what one package may do, the
    // process may. dephawk still decides it per package, above.
    const ceiling = processCeiling(policy({ esbuild: { spawn: true }, chalk: {} }));

    expect(ceiling.sealed).toEqual(['native', 'inspector']);
  });

  it('counts the default policy as a grant to packages in general', () => {
    expect(processCeiling(policy({}, { native: true })).sealed).toEqual([
      'spawn',
      'inspector',
    ]);
  });

  it('does not read a refusal as a grant', () => {
    expect(processCeiling(policy({ a: { spawn: false, native: false } })).sealed).toEqual(
      ['spawn', 'native', 'inspector'],
    );
  });

  it('keeps what the application says it needs', () => {
    expect(processCeiling(policy(), ['spawn']).sealed).toEqual(['native', 'inspector']);
    expect(processCeiling(policy(), ['spawn', 'native', 'inspector']).sealed).toEqual([]);
  });

  it('seals the inspector unless kept: no policy grants one', () => {
    const open = policy({ a: { spawn: true, native: true, eval: true } });

    expect(processCeiling(open).sealed).toEqual(['inspector']);
    expect(processCeiling(open, ['inspector']).sealed).toEqual([]);
  });

  it('knows its own vocabulary', () => {
    expect(isSealable('spawn')).toBe(true);
    expect(isSealable('fs')).toBe(false);
  });
});
