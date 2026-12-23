import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { describe, it, expect } from 'vitest';
import { runtimeLoaderEnv, withDenoPreload } from '../../src/composition/runtime-env.js';

const URL_ = 'file:///opt/dephawk/dist/register.js';

describe('runtimeLoaderEnv', () => {
  it('attaches Node and Bun, and turns JSC tail calls off', () => {
    expect(runtimeLoaderEnv({}, URL_)).toEqual({
      NODE_OPTIONS: `--import ${URL_}`,
      BUN_OPTIONS: `--preload ${URL_}`,
      BUN_JSC_useTailCalls: 'false',
    });
  });

  it('keeps existing options and does not repeat itself', () => {
    const once = runtimeLoaderEnv(
      { NODE_OPTIONS: '--max-old-space-size=4096', BUN_OPTIONS: '--smol' },
      URL_,
    );
    expect(once['NODE_OPTIONS']).toBe(`--max-old-space-size=4096 --import ${URL_}`);
    expect(once['BUN_OPTIONS']).toBe(`--smol --preload ${URL_}`);
    expect(runtimeLoaderEnv(once, URL_)).toEqual(once);
  });
});

describe('runtimeLoaderEnv — reaching a deno child', () => {
  const real = pathToFileURL(resolve('dist/register.js')).href;
  const preload = resolve('dist/deno-preload.cjs');

  it('adds --require of the preload beside the register, for Deno to read', () => {
    const env = runtimeLoaderEnv({}, real);
    const fragment = /\s/.test(preload)
      ? `--require "${preload}"`
      : `--require ${preload}`;

    expect(env['NODE_OPTIONS']).toBe(`--import ${real} ${fragment}`);
    expect(runtimeLoaderEnv(env, real)['NODE_OPTIONS']).toBe(env['NODE_OPTIONS']);
  });

  it('adds nothing when the preload is not there', () => {
    expect(runtimeLoaderEnv({}, URL_)['NODE_OPTIONS']).toBe(`--import ${URL_}`);
  });

  it('ships a preload that does nothing outside Deno', () => {
    const source = readFileSync(preload, 'utf8');
    expect(source).toContain("typeof Deno !== 'undefined'");
    // Loaded here, in Node: it must not throw, and must not load the monitor.
    expect(() => createRequire(import.meta.url)(preload) as unknown).not.toThrow();
  });
});

describe('withDenoPreload', () => {
  it.each([
    [
      ['run', '-A', 'app.ts'],
      ['run', '--preload', URL_, '-A', 'app.ts'],
    ],
    [['test'], ['test', '--preload', URL_]],
    [
      ['serve', 'main.ts'],
      ['serve', '--preload', URL_, 'main.ts'],
    ],
  ])('inserts --preload after the subcommand: %j', (args, expected) => {
    expect(withDenoPreload('deno', args, URL_)).toEqual(expected);
    expect(withDenoPreload('/usr/local/bin/deno', args, URL_)).toEqual(expected);
    expect(withDenoPreload('C:\\deno\\deno.exe', args, URL_)).toEqual(expected);
  });

  it('leaves everything else alone', () => {
    expect(withDenoPreload('node', ['run', 'x'], URL_)).toEqual(['run', 'x']);
    expect(withDenoPreload('deno', ['fmt'], URL_)).toEqual(['fmt']);
    expect(withDenoPreload('deno', [], URL_)).toEqual([]);
    const already = ['run', '--preload', URL_, 'a.ts'];
    expect(withDenoPreload('deno', already, URL_)).toEqual(already);
  });
});
