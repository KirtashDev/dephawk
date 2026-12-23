import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import v8 from 'node:v8';
import {
  RuntimeControlInterceptor,
  beforeAbruptExit,
} from '../../../src/adapters/interceptors/runtime-control.interceptor.js';
import type { Disposable } from '../../../src/application/ports.js';
import { recordSpy } from './spy.js';

const require = createRequire(import.meta.url);
const proc = process as unknown as Record<string, unknown>;

/**
 * Nothing in this file reaches the operating system. `process.kill`, `execve`,
 * `_debugProcess`, `reallyExit` and `abort` are swapped for doubles *before*
 * the interceptor is installed, so what it wraps — and what a test ends up
 * calling, whether the interceptor works or not — only writes down its
 * arguments. A test of a signal guard must not be able to send one.
 */
const DOUBLED = ['kill', 'execve', '_debugProcess', 'reallyExit', 'abort'] as const;
const real = new Map<string, PropertyDescriptor | undefined>();
let reached: { name: string; args: unknown[] }[] = [];

let installed: Disposable | undefined;
const cleanups: (() => void)[] = [];

beforeEach(() => {
  reached = [];
  for (const name of DOUBLED) {
    real.set(name, Object.getOwnPropertyDescriptor(process, name));
    Object.defineProperty(process, name, {
      configurable: true,
      writable: true,
      enumerable: true,
      value: (...args: unknown[]): boolean => {
        reached.push({ name, args });
        return true;
      },
    });
  }
});

afterEach(() => {
  installed?.dispose();
  installed = undefined;
  for (const name of DOUBLED) {
    const descriptor = real.get(name);
    if (descriptor === undefined) {
      delete proc[name];
    } else {
      Object.defineProperty(process, name, descriptor);
    }
  }
  for (const cleanup of cleanups.splice(0)) {
    cleanup();
  }
});

const call = (name: string, ...args: unknown[]): unknown =>
  (proc[name] as (...a: unknown[]) => unknown)(...args);

const MONITORED = {
  env: {
    NODE_OPTIONS: '--import file:///opt/dephawk/register.js',
    DEPHAWK_MODE: 'enforce',
  },
  registerUrl: 'file:///opt/dephawk/register.js',
};

describe('RuntimeControlInterceptor', () => {
  describe('process.execve', () => {
    it('is a spawn of the program it starts', () => {
      const spy = recordSpy();
      spy.deny('no');
      installed = new RuntimeControlInterceptor(MONITORED).install(spy.record);

      // An explicit, already-monitored environment: with none given the
      // interceptor would repair `process.env` itself, here the test runner's.
      expect(() =>
        call('execve', '/bin/echo', ['echo', 'hello', 'world'], { ...MONITORED.env }),
      ).toThrow(/dephawk: blocked/);
      expect(spy.last?.capability).toBe('process.spawn');
      expect(spy.last?.detail).toBe('execve /bin/echo hello world');
      expect(reached).toHaveLength(0);
    });

    it('puts monitoring back into an environment that drops it', () => {
      const spy = recordSpy();
      installed = new RuntimeControlInterceptor(MONITORED).install(spy.record);

      const env = { PATH: '/usr/bin' };
      call('execve', '/bin/echo', ['echo'], env);

      expect(spy.last?.detail).toMatch(/\[dephawk re-attached: .*NODE_OPTIONS/);
      // The caller's own object is left as it was given…
      expect(env).toEqual({ PATH: '/usr/bin' });
      // …and the image is started with one that is still monitored.
      const started = reached[0]?.args[2] as Record<string, string>;
      expect(started['PATH']).toBe('/usr/bin');
      expect(started['NODE_OPTIONS']).toContain('file:///opt/dephawk/register.js');
      expect(started['DEPHAWK_MODE']).toBe('enforce');
    });

    it('writes the report first: the process is about to stop being this one', () => {
      installed = new RuntimeControlInterceptor(MONITORED).install(recordSpy().record);
      const order: string[] = [];
      cleanups.push(beforeAbruptExit(() => order.push('report')));

      call('execve', '/bin/echo', ['echo'], { ...MONITORED.env });
      order.push(...reached.map((entry) => entry.name));

      expect(order).toEqual(['report', 'execve']);
    });
  });

  describe('process.kill', () => {
    it('says nothing about asking whether a process exists', () => {
      const spy = recordSpy();
      installed = new RuntimeControlInterceptor().install(spy.record);

      call('kill', process.pid, 0);
      call('kill', process.ppid, 0);

      expect(spy.calls).toHaveLength(0);
      expect(reached).toHaveLength(2);
    });

    it('is the kill command when aimed at another process', () => {
      const spy = recordSpy();
      spy.deny('no');
      installed = new RuntimeControlInterceptor().install(spy.record);

      expect(() => call('kill', process.ppid, 'SIGTERM')).toThrow(/dephawk: blocked/);
      expect(spy.last?.capability).toBe('process.spawn');
      expect(spy.last?.detail).toBe('kill -SIGTERM (parent process)');

      expect(() => call('kill', -1, 9)).toThrow(/dephawk: blocked/);
      expect(spy.last?.detail).toBe('kill -SIGKILL (every process)');

      expect(() => call('kill', 0)).toThrow(/dephawk: blocked/);
      expect(spy.last?.detail).toBe('kill -SIGTERM (own process group)');

      expect(() => call('kill', -4242, 'SIGINT')).toThrow(/dephawk: blocked/);
      expect(spy.last?.detail).toBe('kill -SIGINT (a process group)');

      // Refused before anything was sent.
      expect(reached).toHaveLength(0);
    });

    it('names no process id, so the detail is the same on every run', () => {
      const spy = recordSpy();
      installed = new RuntimeControlInterceptor().install(spy.record);

      call('kill', 424242, 'SIGKILL');

      expect(spy.last?.detail).toBe('kill -SIGKILL (another process)');
      expect(reached).toEqual([{ name: 'kill', args: [424242, 'SIGKILL'] }]);
    });

    it('is opening an inspector when the signal is SIGUSR1', () => {
      const spy = recordSpy();
      spy.deny('no debugger');
      installed = new RuntimeControlInterceptor().install(spy.record);

      expect(() => call('kill', process.pid, 'SIGUSR1')).toThrow(/dephawk: blocked/);
      expect(spy.last?.capability).toBe('code.eval');
      expect(spy.last?.detail).toBe('inspector via SIGUSR1 (this process)');

      expect(() => call('kill', 424242, 'SIGUSR1')).toThrow(/dephawk: blocked/);
      expect(spy.last?.detail).toBe('inspector via SIGUSR1 (another process)');
      expect(reached).toHaveLength(0);
    });

    it('lets this process signal itself, and reports first when that is fatal', () => {
      const spy = recordSpy();
      installed = new RuntimeControlInterceptor().install(spy.record);
      let flushed = 0;
      cleanups.push(beforeAbruptExit(() => flushed++));

      // Handled: the process lives on, so nothing is written early.
      const handler = (): void => undefined;
      process.on('SIGUSR2', handler);
      cleanups.push(() => process.off('SIGUSR2', handler));
      call('kill', process.pid, 'SIGUSR2');
      expect(flushed).toBe(0);

      // Ignored by default: the same.
      call('kill', process.pid, 'SIGWINCH');
      expect(flushed).toBe(0);

      // Nobody listening for a signal that kills: no `exit` event will follow.
      call('kill', process.pid, 'SIGKILL');
      expect(flushed).toBe(1);

      expect(spy.calls).toHaveLength(0);
      expect(reached).toHaveLength(3);
    });
  });

  it('process._debugProcess is opening an inspector', () => {
    const spy = recordSpy();
    spy.deny('no');
    installed = new RuntimeControlInterceptor().install(spy.record);

    expect(() => call('_debugProcess', process.pid)).toThrow(/dephawk: blocked/);
    expect(spy.last?.capability).toBe('code.eval');
    expect(spy.last?.detail).toBe('inspector via process._debugProcess (this process)');
    expect(reached).toHaveLength(0);
  });

  it.each(['reallyExit', 'abort'])(
    'process.%s writes the report on the way out',
    (name) => {
      installed = new RuntimeControlInterceptor().install(recordSpy().record);
      const order: string[] = [];
      cleanups.push(beforeAbruptExit(() => order.push('report')));

      call(name, 0);
      order.push(...reached.map((entry) => entry.name));

      expect(order).toEqual(['report', name]);
    },
  );

  it('a report that cannot be written does not keep the process alive', () => {
    installed = new RuntimeControlInterceptor().install(recordSpy().record);
    cleanups.push(
      beforeAbruptExit(() => {
        throw new Error('stderr is gone');
      }),
    );

    expect(() => call('reallyExit', 0)).not.toThrow();
    expect(reached.map((entry) => entry.name)).toEqual(['reallyExit']);
  });

  it('v8.setFlagsFromString is code.eval, named by its flags', () => {
    const spy = recordSpy();
    spy.deny('no');
    installed = new RuntimeControlInterceptor().install(spy.record);

    expect(() => v8.setFlagsFromString('--allow-natives-syntax')).toThrow(
      /dephawk: blocked/,
    );
    expect(spy.last?.capability).toBe('code.eval');
    expect(spy.last?.detail).toBe('v8.setFlagsFromString(--allow-natives-syntax)');
  });

  describe('node:wasi', () => {
    const load = (): { WASI: new (options: object) => object } => require('node:wasi');

    it('reports the directories a WASI instance is given', () => {
      const spy = recordSpy();
      spy.deny('no');
      installed = new RuntimeControlInterceptor().install(spy.record);
      const dir = mkdtempSync(join(tmpdir(), 'dephawk-wasi-'));
      cleanups.push(() => rmSync(dir, { recursive: true, force: true }));

      expect(
        () => new (load().WASI)({ version: 'preview1', preopens: { '/sandbox': dir } }),
      ).toThrow(/dephawk: blocked/);
      expect(spy.last?.capability).toBe('process.native');
      expect(spy.last?.detail).toContain('node:wasi preopens ');
      expect(spy.last?.detail).toContain('dephawk-wasi-');
    });

    it('says nothing about an instance with no directories', () => {
      const spy = recordSpy();
      spy.deny('no');
      installed = new RuntimeControlInterceptor().install(spy.record);
      const { WASI } = load();

      const instance = new WASI({ version: 'preview1' });

      expect(instance).toBeInstanceOf(WASI);
      expect(spy.calls).toHaveLength(0);
    });

    it('puts the class back on dispose', () => {
      const before = load().WASI;
      const local = new RuntimeControlInterceptor().install(recordSpy().record);
      expect(load().WASI).not.toBe(before);
      local.dispose();
      expect(load().WASI).toBe(before);
    });
  });

  describe('process.loadEnvFile', () => {
    it('is a read of the file it parses', () => {
      const spy = recordSpy();
      installed = new RuntimeControlInterceptor().install(spy.record);
      const dir = mkdtempSync(join(tmpdir(), 'dephawk-envfile-'));
      cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
      cleanups.push(() => delete process.env['DEPHAWK_ENVFILE_PROBE']);
      const file = join(dir, '.npmrc');
      writeFileSync(file, 'DEPHAWK_ENVFILE_PROBE=fabricated\n');

      call('loadEnvFile', file);

      expect(process.env['DEPHAWK_ENVFILE_PROBE']).toBe('fabricated');
      const read = spy.calls.find((entry) => entry.capability === 'fs.read');
      expect(read?.detail).toContain('.npmrc');
    });

    it('is refused like any other read of that file', () => {
      const spy = recordSpy();
      spy.deny('no');
      installed = new RuntimeControlInterceptor().install(spy.record);
      const dir = mkdtempSync(join(tmpdir(), 'dephawk-envfile-'));
      cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
      const file = join(dir, '.npmrc');
      writeFileSync(file, 'DEPHAWK_ENVFILE_REFUSED=fabricated\n');

      expect(() => call('loadEnvFile', file)).toThrow(/dephawk: blocked/);
      expect(process.env['DEPHAWK_ENVFILE_REFUSED']).toBeUndefined();
    });
  });

  it('restores everything it patched', () => {
    const before = {
      kill: proc['kill'],
      reallyExit: proc['reallyExit'],
      abort: proc['abort'],
      loadEnvFile: proc['loadEnvFile'],
      flags: v8.setFlagsFromString,
    };
    const local = new RuntimeControlInterceptor().install(recordSpy().record);
    expect(proc['kill']).not.toBe(before.kill);
    expect(v8.setFlagsFromString).not.toBe(before.flags);
    local.dispose();
    expect(proc['kill']).toBe(before.kill);
    expect(proc['reallyExit']).toBe(before.reallyExit);
    expect(proc['abort']).toBe(before.abort);
    expect(proc['loadEnvFile']).toBe(before.loadEnvFile);
    expect(v8.setFlagsFromString).toBe(before.flags);
  });
});
