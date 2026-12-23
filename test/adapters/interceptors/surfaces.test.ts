import { describe, it, expect, afterEach } from 'vitest';
import {
  noteSurface,
  patchMethod,
  resetSurfaces,
  surfacesOf,
  withOwner,
} from '../../../src/adapters/interceptors/support.js';
import { createInterceptors } from '../../../src/adapters/interceptors/index.js';

afterEach(() => {
  resetSurfaces();
});

const passthrough =
  (original: (...args: unknown[]) => unknown) =>
  (...args: unknown[]): unknown =>
    original(...args);

describe('surface registry', () => {
  it('records a patched member under the interceptor that installed it', () => {
    const target = { read: () => 'real' };
    const restore = withOwner('demo', () => patchMethod(target, 'read', passthrough));

    expect(restore).not.toBeNull();
    expect(surfacesOf('demo')).toEqual([{ id: 'object.read', state: 'installed' }]);
    expect(surfacesOf('someone-else')).toEqual([]);
  });

  it('reports a member written over since install as displaced', () => {
    const target = { read: (): string => 'real' };
    withOwner('demo', () => patchMethod(target, 'read', passthrough));

    target.read = () => 'replaced';

    expect(surfacesOf('demo')[0]?.state).toBe('displaced');
  });

  it('does not call a displaced hook a displacement when dephawk wrapped it again', () => {
    const target = { read: () => 'real' };
    withOwner('first', () => patchMethod(target, 'read', passthrough));
    withOwner('second', () => patchMethod(target, 'read', passthrough));

    // The second wrapper chains to the first, so both are still in the path.
    expect(surfacesOf('first')[0]?.state).toBe('installed');
    expect(surfacesOf('second')[0]?.state).toBe('installed');
  });

  it('reports a member the runtime does not have as absent', () => {
    const target: Record<string, unknown> = {};
    const restore = withOwner('demo', () => patchMethod(target, 'missing', passthrough));

    expect(restore).toBeNull();
    expect(surfacesOf('demo')).toEqual([{ id: 'object.missing', state: 'absent' }]);
  });

  it('lists an absent member once however many times install runs', () => {
    const target: Record<string, unknown> = {};
    for (let i = 0; i < 3; i++) {
      withOwner('demo', () => patchMethod(target, 'missing', passthrough));
    }
    expect(surfacesOf('demo')).toHaveLength(1);
  });

  it('forgets a surface once it is restored', () => {
    const target = { read: () => 'real' };
    const restore = withOwner('demo', () => patchMethod(target, 'read', passthrough));
    restore?.();

    expect(surfacesOf('demo')).toEqual([]);
    expect(target.read()).toBe('real');
  });

  it('does not read a displaced member through a getter', () => {
    const target = { read: () => 'real' };
    withOwner('demo', () => patchMethod(target, 'read', passthrough));
    let touched = false;
    Object.defineProperty(target, 'read', {
      configurable: true,
      get() {
        touched = true;
        return () => 'trap';
      },
    });

    expect(surfacesOf('demo')[0]?.state).toBe('displaced');
    expect(touched).toBe(false);
  });

  it('tracks a hook installed some other way through noteSurface', () => {
    let inPlace = true;
    const forget = withOwner('demo', () => noteSurface('process.env', () => inPlace));

    expect(surfacesOf('demo')).toEqual([{ id: 'process.env', state: 'installed' }]);
    inPlace = false;
    expect(surfacesOf('demo')[0]?.state).toBe('displaced');
    forget();
    expect(surfacesOf('demo')).toEqual([]);
  });

  it('treats a liveness check that throws as displaced, not as a crash', () => {
    withOwner('demo', () =>
      noteSurface('odd', () => {
        throw new Error('revoked');
      }),
    );
    expect(surfacesOf('demo')[0]?.state).toBe('displaced');
  });

  it('names built-in members readably', () => {
    const interceptors = createInterceptors();
    const disposables = interceptors.map((i) => i.install(() => ({ allow: true })));
    try {
      const ids = (name: string): string[] =>
        (interceptors.find((i) => i.name === name)?.surfaces?.() ?? []).map((s) => s.id);

      expect(ids('fs')).toContain('node:fs.readFileSync');
      expect(ids('socket')).toContain('node:net.Socket.prototype.connect');
      expect(ids('net')).toContain('globalThis.fetch');
      expect(ids('env')).toContain('process.env');
      expect(ids('worker')).toContain('node:worker_threads.Worker');
      // Every interceptor that hooks anything on this runtime says so. Two have
      // nothing to hook on some runtimes: `bun` outside Bun, and `sqlite` where
      // `node:sqlite` does not exist yet (Node 20).
      for (const interceptor of interceptors) {
        if (interceptor.name === 'bun' || interceptor.name === 'sqlite') {
          continue;
        }
        const installed = (interceptor.surfaces?.() ?? []).filter(
          (s) => s.state === 'installed',
        );
        expect(installed.length, interceptor.name).toBeGreaterThan(0);
      }
    } finally {
      for (const disposable of disposables.reverse()) {
        disposable.dispose();
      }
    }
  });

  it('leaves nothing registered after every interceptor is disposed', () => {
    const interceptors = createInterceptors();
    const disposables = interceptors.map((i) => i.install(() => ({ allow: true })));
    for (const disposable of disposables.reverse()) {
      disposable.dispose();
    }
    for (const interceptor of interceptors) {
      const live = (interceptor.surfaces?.() ?? []).filter((s) => s.state !== 'absent');
      expect(live, interceptor.name).toEqual([]);
    }
  });
});
