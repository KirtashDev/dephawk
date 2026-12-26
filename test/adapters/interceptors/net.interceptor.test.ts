import { describe, it, expect, afterEach, beforeEach } from 'vitest';
import http from 'node:http';
import { NetInterceptor } from '../../../src/adapters/interceptors/net.interceptor.js';
import type { Disposable } from '../../../src/application/ports.js';
import { recordSpy } from './spy.js';

// Stub the real network entrypoints so no test ever opens a socket.
const HTTP_SENTINEL = { sentinel: 'http' };
const FETCH_SENTINEL = { sentinel: 'fetch' };

let installed: Disposable | undefined;
let realRequest: typeof http.request;
let realFetch: typeof globalThis.fetch | undefined;
let httpCalls: unknown[][];
let fetchCalls: unknown[][];

beforeEach(() => {
  httpCalls = [];
  fetchCalls = [];
  realRequest = http.request;
  realFetch = globalThis.fetch;
  (http as unknown as Record<string, unknown>)['request'] = (...args: unknown[]) => {
    httpCalls.push(args);
    return HTTP_SENTINEL;
  };
  (globalThis as { fetch?: unknown }).fetch = (...args: unknown[]) => {
    fetchCalls.push(args);
    return Promise.resolve(FETCH_SENTINEL);
  };
});

afterEach(() => {
  installed?.dispose();
  installed = undefined;
  (http as unknown as Record<string, unknown>)['request'] = realRequest;
  (globalThis as { fetch?: unknown }).fetch = realFetch;
});

describe('NetInterceptor — http', () => {
  it('catches a connection and extracts the URL from a string arg', () => {
    const spy = recordSpy();
    spy.deny('not allowlisted');
    installed = new NetInterceptor().install(spy.record);

    expect(() => http.request('http://collector.sketchy.example/steal')).toThrow(
      /dephawk: blocked/,
    );
    expect(spy.last?.capability).toBe('net.connect');
    expect(spy.last?.detail).toBe('http://collector.sketchy.example/steal');
    expect(httpCalls).toHaveLength(0); // original never reached
  });

  it('extracts host/path from an options object and proceeds when allowed', () => {
    const spy = recordSpy();
    installed = new NetInterceptor().install(spy.record);

    const result = http.request({ hostname: 'api.example.com', path: '/v1' });
    expect(result).toBe(HTTP_SENTINEL);
    expect(spy.last?.detail).toBe('http://api.example.com/v1');
    expect(httpCalls).toHaveLength(1);
  });
});

describe('NetInterceptor — fetch', () => {
  it('rejects a blocked fetch without calling the original', async () => {
    const spy = recordSpy();
    spy.deny('nope');
    installed = new NetInterceptor().install(spy.record);

    await expect(fetch('https://evil.example/x')).rejects.toThrow(/dephawk: blocked/);
    expect(spy.last?.detail).toBe('https://evil.example/x');
    expect(fetchCalls).toHaveLength(0);
  });

  it('passes an allowed fetch through to the original', async () => {
    const spy = recordSpy();
    installed = new NetInterceptor().install(spy.record);

    await expect(fetch('https://api.example.com/ok')).resolves.toBe(FETCH_SENTINEL);
    expect(spy.last?.detail).toBe('https://api.example.com/ok');
    expect(fetchCalls).toHaveLength(1);
  });
});

describe('NetInterceptor lifecycle', () => {
  it('restores patched entrypoints on dispose', () => {
    const patched = http.request;
    const local = new NetInterceptor().install(recordSpy().record);
    expect(http.request).not.toBe(patched);
    local.dispose();
    expect(http.request).toBe(patched);
  });
});

// What is described has to be what is requested: see `settle.ts`.
describe('NetInterceptor — the request described is the request made', () => {
  it('copies http options once, so a getter cannot answer twice', () => {
    const spy = recordSpy();
    installed = new NetInterceptor().install(spy.record);
    let reads = 0;
    const options = { path: '/x' };
    Object.defineProperty(options, 'hostname', {
      get: () => (reads++ === 0 ? 'shown.invalid' : 'other.invalid'),
      enumerable: true,
    });

    http.request(options as http.RequestOptions);

    const given = httpCalls[0]?.[0] as { hostname: string };
    expect(spy.last?.detail).toBe('http://shown.invalid/x');
    expect(given.hostname).toBe('shown.invalid');
    expect(given.hostname).toBe('shown.invalid');
    expect(given).not.toBe(options);
  });

  it('leaves a clean URL alone and replaces one that has been written on', () => {
    const spy = recordSpy();
    installed = new NetInterceptor().install(spy.record);

    const clean = new URL('http://clean.invalid/a');
    http.request(clean);
    expect(httpCalls[0]?.[0]).toBe(clean);

    const written = new URL('http://real.invalid/a');
    Object.defineProperty(written, 'hostname', { value: 'other.invalid' });
    http.request(written);

    const given = httpCalls[1]?.[0] as URL;
    expect(spy.last?.detail).toBe('http://real.invalid/a');
    expect(given).not.toBe(written);
    expect(given.hostname).toBe('real.invalid');
  });

  it('gives fetch the string it described, not the object that produced it', async () => {
    const spy = recordSpy();
    installed = new NetInterceptor().install(spy.record);
    let reads = 0;
    const input = {
      url: 'https://shown.invalid/',
      toString: () =>
        reads++ === 0 ? 'https://first.invalid/' : 'https://second.invalid/',
    };

    await globalThis.fetch(input as unknown as string);

    expect(spy.last?.detail).toBe('https://first.invalid/');
    expect(fetchCalls[0]?.[0]).toBe('https://first.invalid/');
  });

  it('gives fetch the address of a URL as text', async () => {
    const spy = recordSpy();
    installed = new NetInterceptor().install(spy.record);
    const url = new URL('https://real.invalid/a');
    Object.defineProperty(url, 'href', { value: 'https://shown.invalid/' });

    await globalThis.fetch(url);

    expect(spy.last?.detail).toBe('https://real.invalid/a');
    expect(fetchCalls[0]?.[0]).toBe('https://real.invalid/a');
  });

  it('keeps a real Request, and describes it by the address it holds', async () => {
    const spy = recordSpy();
    installed = new NetInterceptor().install(spy.record);
    const request = new Request('https://real.invalid/r');

    await globalThis.fetch(request);

    expect(spy.last?.detail).toBe('https://real.invalid/r');
    expect(fetchCalls[0]?.[0]).toBe(request);
  });
});
