import { describe, it, expect } from 'vitest';
import {
  ConfigLoadError,
  EnvPolicyLoader,
  FileConfigPolicyLoader,
} from '../../src/adapters/config/policy-loader.js';

describe('EnvPolicyLoader', () => {
  it('returns permissive when no policy env is present', async () => {
    const policy = await new EnvPolicyLoader({}).load();
    expect(policy.mode).toBe('observe');
    expect(policy.packages).toEqual({});
  });

  it('parses DEPHAWK_POLICY JSON', async () => {
    const json = JSON.stringify({ mode: 'enforce', packages: { a: { spawn: true } } });
    const policy = await new EnvPolicyLoader({ DEPHAWK_POLICY: json }).load();
    expect(policy.mode).toBe('enforce');
    expect(policy.packages['a']?.spawn).toBe(true);
  });

  it('falls back to permissive on invalid JSON', async () => {
    const policy = await new EnvPolicyLoader({ DEPHAWK_POLICY: '{not json' }).load();
    expect(policy.mode).toBe('observe');
  });

  it('lets DEPHAWK_MODE override the policy mode', async () => {
    const json = JSON.stringify({ mode: 'observe' });
    const policy = await new EnvPolicyLoader({
      DEPHAWK_POLICY: json,
      DEPHAWK_MODE: 'enforce',
    }).load();
    expect(policy.mode).toBe('enforce');
  });

  it('lets DEPHAWK_MODE tighten but never loosen a pinned policy', async () => {
    // A dependency that spawns a child with DEPHAWK_MODE=observe used to
    // downgrade it out of enforce and run its blocked calls freely. The pinned
    // policy's mode is authoritative on this path; DEPHAWK_MODE may only make it
    // stricter.
    const enforced = await new EnvPolicyLoader({
      DEPHAWK_POLICY: JSON.stringify({ mode: 'enforce' }),
      DEPHAWK_MODE: 'observe',
    }).load();
    expect(enforced.mode).toBe('enforce');
  });
});

describe('FileConfigPolicyLoader', () => {
  it('returns permissive (with mode override) when configPath is null', async () => {
    const policy = await new FileConfigPolicyLoader({
      configPath: null,
      env: { DEPHAWK_MODE: 'enforce' },
    }).load();
    expect(policy.mode).toBe('enforce');
  });

  it('imports a default-exported config', async () => {
    const loader = new FileConfigPolicyLoader({
      configPath: '/x/dephawk.config.js',
      importer: async () => ({
        default: { mode: 'enforce', packages: { z: { env: true } } },
      }),
    });
    const policy = await loader.load();
    expect(policy.mode).toBe('enforce');
    expect(policy.packages['z']?.env).toBe(true);
  });

  it('accepts a module-shaped (non-default) config', async () => {
    const loader = new FileConfigPolicyLoader({
      configPath: '/x/config.js',
      importer: async () => ({ mode: 'enforce' }),
    });
    expect((await loader.load()).mode).toBe('enforce');
  });

  // A file that was named and cannot be used is an error, not a quieter
  // policy: what used to stand in for it was observe mode with nothing denied,
  // so an `enforce` file with a stray character ran its command unprotected
  // (ADR 0026).
  const failure = async (module: () => unknown): Promise<ConfigLoadError> => {
    const loader = new FileConfigPolicyLoader({
      configPath: '/x/dephawk.config.js',
      env: {},
      importer: async () => module(),
    });
    const error: unknown = await loader.load().then(
      (policy) => policy,
      (thrown: unknown) => thrown,
    );
    expect(error).toBeInstanceOf(ConfigLoadError);
    return error as ConfigLoadError;
  };

  it('fails when the import throws, and says why', async () => {
    const error = await failure(() => {
      throw new SyntaxError("Unexpected token ';'");
    });
    expect(error.message).toContain('/x/dephawk.config.js');
    expect(error.message).toContain("Unexpected token ';'");
    expect(error.configPath).toBe('/x/dephawk.config.js');
  });

  it.each([
    ['a string', 'enforce', 'a string'],
    ['a function', () => ({ mode: 'enforce' }), 'a function'],
    ['null', null, 'null'],
    ['an array', [{ mode: 'enforce' }], 'an array'],
    ['nothing', undefined, 'a undefined'],
  ])('fails when the default export is %s', async (_name, value, said) => {
    const error = await failure(() => ({ default: value }));
    expect(error.message).toContain(said);
    expect(error.message).toContain('not a policy object');
  });

  it('fails when nothing exported is a policy — `module.export = {…}`', async () => {
    // What `import()` gives for a CommonJS file that assigned to the wrong name.
    const error = await failure(() => ({ default: {} }));
    expect(error.message).toContain('none of mode, authority, default, packages');
  });

  it('fails when the policy is a named export and not the default one', async () => {
    const error = await failure(() => ({ policy: { mode: 'enforce' } }));
    expect(error.message).toContain('default export');
  });

  it.each([
    ['enforced', '"enforced"'],
    ['ENFORCE', '"ENFORCE"'],
    [true, 'a boolean'],
  ])('fails when mode is %s', async (mode, said) => {
    const error = await failure(() => ({ default: { mode, packages: {} } }));
    expect(error.message).toContain(`mode is ${said}`);
  });

  it('still drops a grant it does not understand: that is the strict direction', async () => {
    const loader = new FileConfigPolicyLoader({
      configPath: '/x/dephawk.config.js',
      env: {},
      importer: async () => ({
        default: { mode: 'enforce', packages: { a: { spawn: 'yes', net: 7 } } },
      }),
    });
    const policy = await loader.load();
    expect(policy.mode).toBe('enforce');
    expect(policy.packages['a']?.spawn).toBeUndefined();
    expect(policy.packages['a']?.net).toBeUndefined();
  });

  it('a policy with no mode is an observe one, as before', async () => {
    const loader = new FileConfigPolicyLoader({
      configPath: '/x/dephawk.config.js',
      env: {},
      importer: async () => ({ default: { packages: {} } }),
    });
    expect((await loader.load()).mode).toBe('observe');
  });

  it('does not let DEPHAWK_MODE stand in for a file that failed', async () => {
    const loader = new FileConfigPolicyLoader({
      configPath: '/x/dephawk.config.js',
      env: { DEPHAWK_MODE: 'enforce' },
      importer: async () => {
        throw new Error('boom');
      },
    });
    await expect(loader.load()).rejects.toBeInstanceOf(ConfigLoadError);
  });
});
