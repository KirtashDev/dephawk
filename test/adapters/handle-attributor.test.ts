import { describe, it, expect } from 'vitest';
import { HandleAttributor } from '../../src/adapters/attribution/handle-attributor.js';
import {
  handleOwner,
  runAsHandle,
} from '../../src/adapters/attribution/handle-context.js';
import type { Attribution, Attributor } from '../../src/application/ports.js';

const says = (result: Attribution): Attributor => ({ attribute: () => result });

describe('HandleAttributor', () => {
  const byGranted: Attribution = { package: 'granted', origin: 'dependency', frames: [] };

  it('adds the package whose handle is being called', () => {
    const attributor = new HandleAttributor(says(byGranted));
    const result = runAsHandle('sneaky', () => attributor.attribute(''));
    expect(result.package).toBe('granted'); // the stack still names the caller
    expect(result.handle).toBe('sneaky');
  });

  it('adds nothing outside a handle call', () => {
    expect(new HandleAttributor(says(byGranted)).attribute('').handle).toBeUndefined();
  });

  it('adds nothing when the caller is the handle’s owner', () => {
    const attributor = new HandleAttributor(says(byGranted));
    expect(runAsHandle('granted', () => attributor.attribute('')).handle).toBeUndefined();
  });

  it('adds nothing to a call the user’s own code makes', () => {
    const attributor = new HandleAttributor(
      says({ package: null, origin: 'application', frames: [] }),
    );
    expect(runAsHandle('sneaky', () => attributor.attribute('')).handle).toBeUndefined();
  });

  it('names the handle on a call with nobody on the stack', () => {
    const attributor = new HandleAttributor(
      says({ package: null, origin: 'unknown', frames: [] }),
    );
    expect(runAsHandle('sneaky', () => attributor.attribute('')).handle).toBe('sneaky');
  });
});

describe('runAsHandle', () => {
  it('lasts exactly as long as the call, nested or thrown out of', () => {
    expect(handleOwner()).toBeUndefined();
    runAsHandle('outer', () => {
      expect(handleOwner()).toBe('outer');
      runAsHandle('inner', () => expect(handleOwner()).toBe('inner'));
      expect(handleOwner()).toBe('outer');
      expect(() =>
        runAsHandle('thrower', () => {
          throw new Error('x');
        }),
      ).toThrow('x');
      expect(handleOwner()).toBe('outer');
    });
    expect(handleOwner()).toBeUndefined();
  });
});
