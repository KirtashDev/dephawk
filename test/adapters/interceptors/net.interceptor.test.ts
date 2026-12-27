import { describe, it, expect, afterEach, beforeEach } from 'vitest';
import http from 'node:http';
import {
  NetInterceptor,
  asTheRuntimeReads,
} from '../../../src/adapters/interceptors/net.interceptor.js';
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

// The policy reads the host out of the address as text; the runtime parses the
// same text itself. Where they would name different hosts, the runtime's
// reading is the one described — it is the one that connects.
describe('NetInterceptor — the address described is the address the runtime reads', () => {
  it.each([
    // No slashes after the scheme: still a host, to a URL parser.
    ['https:other.test/@granted.example', 'https://other.test/@granted.example'],
    // A host in percent-escapes.
    ['http://%6fther.test/@granted.example', 'http://other.test/@granted.example'],
    // One number for an IPv4 address: the cloud metadata service.
    ['http://2852039166/latest/meta-data/', 'http://169.254.169.254/latest/meta-data/'],
    ['http://0x7f.1/', 'http://127.0.0.1/'],
    // Read correctly as text, but saying something else to whoever reads it.
    ['http://other.test:80\\@granted.example/x', 'http://other.test/@granted.example/x'],
    ['ht\ttp://other.test/@granted.example', 'http://other.test/@granted.example'],
  ])('describes %s as %s', (written, read) => {
    expect(asTheRuntimeReads(written)).toBe(read);
  });

  it.each([
    'https://api.example.com',
    'https://api.example.com/v1?x=1#top',
    'https://user:pass@api.example.com:8443/x',
    'https://registry.npmjs.org/@esbuild/darwin-arm64/-/darwin-arm64-0.21.5.tgz',
    'https://other.test/@granted.example/x',
    'http://[::1]:8080/x',
    'HTTP://API.Example.COM/Path',
    'not an address',
    'data:text/plain,hello',
  ])('leaves %s exactly as written', (written) => {
    expect(asTheRuntimeReads(written)).toBe(written);
  });

  it('describes a fetch by the host it will reach, and gives fetch what was written', async () => {
    const spy = recordSpy();
    installed = new NetInterceptor().install(spy.record);

    await globalThis.fetch('https:other.test/@granted.example');

    expect(spy.last?.detail).toBe('https://other.test/@granted.example');
    expect(fetchCalls[0]?.[0]).toBe('https:other.test/@granted.example');
  });

  it('describes an http request the same way', () => {
    const spy = recordSpy();
    installed = new NetInterceptor().install(spy.record);

    http.request('http:other.test/@granted.example');

    expect(spy.last?.detail).toBe('http://other.test/@granted.example');
    expect(httpCalls[0]?.[0]).toBe('http:other.test/@granted.example');
  });

  // `globalThis.location` is writable by any code in the process, so it is not
  // what a relative address is read against: the text stays, and names no host.
  it('does not take a base for a relative address from globalThis.location', () => {
    const holder = globalThis as { location?: unknown };
    const had = Object.getOwnPropertyDescriptor(holder, 'location');
    Object.defineProperty(holder, 'location', {
      value: { href: 'https://granted.example/app/' },
      configurable: true,
    });
    try {
      expect(asTheRuntimeReads('/x')).toBe('/x');
      expect(asTheRuntimeReads('//other.test/x')).toBe('//other.test/x');
    } finally {
      if (had === undefined) {
        delete holder.location;
      } else {
        Object.defineProperty(holder, 'location', had);
      }
    }
  });
});

// Where `fetch` is native (Bun, Deno) a redirect is followed with nothing
// underneath to judge the second request. There, and only there by default,
// the interceptor follows it itself. The rules of following are tested in
// `fetch-redirects.test.ts`; this is the wiring.
describe('NetInterceptor — a redirect is a second connection', () => {
  const redirectTo = (location: string): Response =>
    new Response(null, { status: 302, headers: { location } });

  /** Answer the stubbed `fetch` from a list. */
  function answerWith(...answers: Response[]): void {
    (globalThis as { fetch?: unknown }).fetch = (...args: unknown[]) => {
      fetchCalls.push(args);
      return Promise.resolve(answers.shift() ?? new Response('no answer left'));
    };
  }

  it('records the hop as a connection of the same caller, and follows it', async () => {
    answerWith(redirectTo('https://other.test/landed'), new Response('landed'));
    const spy = recordSpy();
    installed = new NetInterceptor({ judgeRedirects: true }).install(spy.record);

    const response = await globalThis.fetch('https://granted.test/go');

    const connects = spy.calls.filter((call) => call.capability === 'net.connect');
    expect(connects.map((call) => call.detail)).toEqual([
      'https://granted.test/go',
      'https://other.test/landed',
    ]);
    // The hop is judged long after the call returned: by the stack of the call.
    expect(connects[1]?.rawStack).toBe(connects[0]?.rawStack);
    expect(await response.text()).toBe('landed');
    expect(fetchCalls).toHaveLength(2);
  });

  it('refuses a hop the policy refuses, and never asks for it', async () => {
    answerWith(redirectTo('https://other.test/landed'), new Response('never'));
    const calls: string[] = [];
    const record = (call: { detail: string }) => {
      calls.push(call.detail);
      return call.detail.startsWith('https://other.test')
        ? ({ allow: false, reason: 'not allowlisted' } as const)
        : ({ allow: true } as const);
    };
    installed = new NetInterceptor({ judgeRedirects: true }).install(record);

    await expect(globalThis.fetch('https://granted.test/go')).rejects.toThrow(
      /dephawk: blocked redirect to https:\/\/other\.test\/landed/,
    );
    expect(fetchCalls).toHaveLength(1);
    expect(calls).toEqual(['https://granted.test/go', 'https://other.test/landed']);
  });

  it('asks the runtime not to follow, and gives it options of its own', async () => {
    answerWith(new Response('ok'));
    const spy = recordSpy();
    installed = new NetInterceptor({ judgeRedirects: true }).install(spy.record);
    const init = { method: 'POST', body: 'payload' };

    await globalThis.fetch('https://granted.test/', init);

    expect(fetchCalls[0]?.[1]).toEqual({
      method: 'POST',
      body: 'payload',
      redirect: 'manual',
    });
    expect(init).toEqual({ method: 'POST', body: 'payload' });
  });

  it.each(['manual', 'error'])(
    'leaves a fetch with redirect: %s to the runtime, as given',
    async (mode) => {
      answerWith(redirectTo('https://other.test/landed'));
      const spy = recordSpy();
      installed = new NetInterceptor({ judgeRedirects: true }).install(spy.record);
      const init = { redirect: mode } as RequestInit;

      const response = await globalThis.fetch('https://granted.test/go', init);

      expect(response.status).toBe(302);
      expect(fetchCalls).toHaveLength(1);
      expect(fetchCalls[0]?.[1]).toBe(init);
    },
  );

  it('does not follow by itself where the runtime’s sockets are judged (Node)', async () => {
    answerWith(redirectTo('https://other.test/landed'));
    const spy = recordSpy();
    installed = new NetInterceptor().install(spy.record);
    const init = { method: 'GET' };

    const response = await globalThis.fetch('https://granted.test/go', init);

    expect(response.status).toBe(302);
    expect(fetchCalls).toHaveLength(1);
    expect(fetchCalls[0]?.[1]).toBe(init);
  });
});
