import { describe, it, expect } from 'vitest';
import {
  capableBuiltin,
  handleOnModule,
} from '../../../src/adapters/interceptors/handles.js';
import { handleOwner } from '../../../src/adapters/attribution/handle-context.js';
import {
  behindHandle,
  isHandle,
  isWrapper,
  patchMethod,
} from '../../../src/adapters/interceptors/support.js';

/** A stand-in for a built-in's exports: a few functions that say who called. */
function fakeModule(): Record<string, unknown> {
  class Stream {
    readonly owner = handleOwner();
  }
  return {
    read: (path: string): string => `${handleOwner() ?? 'nobody'}:${path}`,
    self(this: unknown): unknown {
      return this;
    },
    Stream,
    constants: { O_RDONLY: 0 },
    promises: { read: async (path: string) => `${handleOwner() ?? 'nobody'}:${path}` },
  };
}

describe('capableBuiltin', () => {
  it('knows a built-in with or without the node: prefix', () => {
    expect(capableBuiltin('fs')).toBe('fs');
    expect(capableBuiltin('node:child_process')).toBe('child_process');
    expect(capableBuiltin('node:fs/promises')).toBe('fs/promises');
  });

  it('leaves everything else alone', () => {
    expect(capableBuiltin('path')).toBeNull();
    expect(capableBuiltin('node:events')).toBeNull();
    expect(capableBuiltin('./fs')).toBeNull();
    expect(capableBuiltin(undefined)).toBeNull();
  });
});

describe('a package’s own copy of a built-in', () => {
  it('runs each function as that package’s handle', () => {
    const real = fakeModule();
    const copy = handleOnModule('some-pkg', real) as typeof real;

    expect((copy['read'] as (p: string) => string)('/a')).toBe('some-pkg:/a');
    expect((real['read'] as (p: string) => string)('/a')).toBe('nobody:/a');
    expect(handleOwner()).toBeUndefined();
  });

  it('still does so when the function is passed around and called by someone else', () => {
    const copy = handleOnModule('some-pkg', fakeModule()) as {
      read: (p: string) => string;
    };
    const read = copy.read;
    const later = [read].map((fn) => fn('/b'));
    expect(later).toEqual(['some-pkg:/b']);
    expect(Reflect.apply(read, null, ['/c'])).toBe('some-pkg:/c');
    expect(read.bind(null, '/d')()).toBe('some-pkg:/d');
  });

  it('is one copy per package, and the same one each time', () => {
    const real = fakeModule();
    const a = handleOnModule('a', real) as typeof real;
    const b = handleOnModule('b', real) as typeof real;

    expect(handleOnModule('a', real)).toBe(a);
    expect(a['read']).toBe(a['read']);
    expect(a).not.toBe(b);
    expect(a['read']).not.toBe(b['read']);
  });

  it('reaches one level down, into promises', async () => {
    const copy = handleOnModule('some-pkg', fakeModule()) as {
      promises: { read: (p: string) => Promise<string> };
    };
    await expect(copy.promises.read('/a')).resolves.toBe('some-pkg:/a');
  });

  it('hands a class over as it is, so instances still point back at it', () => {
    const real = fakeModule();
    const copy = handleOnModule('some-pkg', real) as typeof real;
    const Stream = copy['Stream'] as new () => { owner: unknown; constructor: unknown };

    expect(Stream).toBe(real['Stream']);
    expect(new Stream().constructor).toBe(Stream);
  });

  it('passes plain values and the real `this` through', () => {
    const real = fakeModule();
    const copy = handleOnModule('some-pkg', real) as typeof real;

    expect(copy['constants']).toBe(real['constants']);
    expect((copy['self'] as () => unknown)()).toBe(real);
    expect(Object.keys(copy)).toEqual(Object.keys(real));
    expect('read' in copy).toBe(true);
  });

  it('answers a property descriptor with the copy, not the real function', () => {
    const real = fakeModule();
    const copy = handleOnModule('some-pkg', real) as typeof real;
    const value = Object.getOwnPropertyDescriptor(copy, 'read')?.value as (
      p: string,
    ) => string;

    expect(value).toBe(copy['read']);
    expect(value('/a')).toBe('some-pkg:/a');
  });

  it('patches the real module when a package patches its copy', () => {
    const real = fakeModule();
    const copy = handleOnModule('patcher', real) as typeof real;
    const patched = (): string => 'patched';

    copy['read'] = patched;
    expect(real['read']).toBe(patched);
  });

  it('never leaves one package’s handle in the real module', () => {
    const real = fakeModule();
    const original = real['read'];
    const copy = handleOnModule('patcher', real) as typeof real;

    const saved = copy['read']; // the patcher's copy of the function
    copy['read'] = (): string => 'temporary';
    copy['read'] = saved; // "restore" — must put back the real one

    expect(real['read']).toBe(original);
    Object.defineProperty(copy, 'read', {
      value: saved,
      configurable: true,
      writable: true,
    });
    expect(real['read']).toBe(original);
  });

  it('does not lie about a property that can never change', () => {
    const real: Record<string, unknown> = {};
    const fixed = (): string => 'fixed';
    Object.defineProperty(real, 'fixed', { value: fixed, enumerable: true });
    const copy = handleOnModule('some-pkg', real) as typeof real;

    expect(copy['fixed']).toBe(fixed); // a proxy must report it as it is
  });

  it('is recognised as a handle, and unwraps to what it stands for', () => {
    const real = fakeModule();
    const copy = handleOnModule('some-pkg', real) as typeof real;

    expect(isHandle(copy)).toBe(true);
    expect(isHandle(real)).toBe(false);
    expect(behindHandle(copy)).toBe(real);
    expect(behindHandle(copy['read'])).toBe(real['read']);
    expect(handleOnModule('other', copy)).toBe(copy); // never a copy of a copy
  });

  it('keeps an intercepted built-in recognisable through the copy', () => {
    // The scheduler follows `setTimeout(fs.readFileSync, …)` by recognising the
    // function as one dephawk wrapped. A package's copy of it must still be.
    const real: Record<string, (...args: unknown[]) => unknown> = { read: () => 'x' };
    const restore = patchMethod(
      real,
      'read',
      (original) =>
        (...args) =>
          original(...args),
    );
    const copy = handleOnModule('some-pkg', real) as typeof real;

    expect(isWrapper(real['read'])).toBe(true);
    expect(isWrapper(copy['read'])).toBe(true);
    restore?.();
  });
});
