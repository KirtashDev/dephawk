import { describe, it, expect } from 'vitest';
import { withoutSystemCa } from '../../src/composition/os-sandbox.js';

describe('withoutSystemCa', () => {
  it('withdraws the request for the system certificate store, and says what it took', () => {
    const { env, dropped } = withoutSystemCa({
      NODE_USE_SYSTEM_CA: '1',
      NODE_OPTIONS: '--import ./register.js --use-system-ca --max-old-space-size=4096',
      PATH: '/usr/bin',
    });

    expect(env['NODE_USE_SYSTEM_CA']).toBeUndefined();
    expect(env['NODE_OPTIONS']).toBe('--import ./register.js --max-old-space-size=4096');
    expect(env['PATH']).toBe('/usr/bin');
    expect(dropped).toEqual(['NODE_USE_SYSTEM_CA', '--use-system-ca']);
  });

  it('leaves alone an environment that never asked', () => {
    const before = {
      NODE_OPTIONS: '--import ./use-system-ca-loader.js',
      PATH: '/usr/bin',
    };
    const { env, dropped } = withoutSystemCa(before);

    expect(env).toEqual(before);
    expect(dropped).toEqual([]);
  });

  it('does not change the environment it was given', () => {
    const before = { NODE_USE_SYSTEM_CA: '1' };
    withoutSystemCa(before);
    expect(before['NODE_USE_SYSTEM_CA']).toBe('1');
  });
});
