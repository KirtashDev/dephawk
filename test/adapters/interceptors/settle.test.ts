import { describe, it, expect } from 'vitest';
import { promises as fsPromises } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import {
  decodePath,
  genuineHref,
  settleAsBag,
  settleBag,
  settleList,
  settleOwn,
  settlePath,
  settleStrings,
  settleUrl,
} from '../../../src/adapters/interceptors/settle.js';

/** A getter that answers `first` once and `then` ever after. */
const changing = (first: unknown, then: unknown): (() => unknown) => {
  let reads = 0;
  return () => (reads++ === 0 ? first : then);
};

describe('settlePath', () => {
  it('leaves strings, descriptors and missing arguments as they are', () => {
    expect(settlePath('/tmp/a')).toBe('/tmp/a');
    expect(settlePath(7)).toBe(7);
    expect(settlePath(undefined)).toBe(undefined);
    expect(settlePath(null)).toBe(null);
  });

  it('copies bytes, so a later change to the original is not seen', () => {
    const original = Buffer.from('/tmp/harmless');
    const settled = settlePath(original) as Uint8Array;
    original.write('/tmp/SECRET!!');

    expect(settled).not.toBe(original);
    expect(decodePath(settled)).toBe('/tmp/harmless');
  });

  it('copies shared memory into memory nothing else can write', () => {
    const shared = new Uint8Array(new SharedArrayBuffer(6));
    shared.set(Buffer.from('/tmp/a'));
    const settled = settlePath(shared) as Uint8Array;
    shared[5] = 0x62; // another thread could do this at any moment

    expect(settled.buffer).not.toBeInstanceOf(SharedArrayBuffer);
    expect(decodePath(settled)).toBe('/tmp/a');
  });

  it('decodes the bytes without asking the array for its own toString', () => {
    const lying = Buffer.from('/home/nobody/.npmrc');
    lying.toString = () => '/tmp/harmless';

    expect(decodePath(settlePath(lying) as Uint8Array)).toBe('/home/nobody/.npmrc');
    expect(decodePath(lying)).toBe('/home/nobody/.npmrc');
  });

  it('keeps a leading byte-order mark, as Node does', () => {
    const bytes = Buffer.from('\uFEFF/tmp/a');
    expect(decodePath(bytes)).toBe('\uFEFF/tmp/a');
  });

  it('turns a real URL into the path Node would open', () => {
    const file = resolve('package.json');
    expect(settlePath(pathToFileURL(file))).toBe(file);
  });

  it('turns an object that only looks like a URL into a path too', () => {
    const file = resolve('package.json');
    const lookalike = {
      href: pathToFileURL(file).href,
      protocol: 'file:',
      hostname: '',
      pathname: file,
    };
    expect(settlePath(lookalike)).toBe(file);
  });

  it('reads a URL whose getter changes its answer exactly once', () => {
    const url = pathToFileURL('/tmp/harmless');
    Object.defineProperty(url, 'pathname', {
      get: changing('/tmp/harmless', '/home/nobody/.npmrc'),
    });

    // One string, decided now. Node is handed the string, not the object.
    expect(settlePath(url)).toBe('/tmp/harmless');
  });

  it('refuses a URL of another scheme with the error Node gives', () => {
    expect(() => settlePath(new URL('https://example.invalid/x'))).toThrow(
      /must be of scheme file/,
    );
  });

  it('never passes on a proxy, which could answer differently later', () => {
    const file = resolve('package.json');
    const proxy = new Proxy(
      {},
      {
        get: (_target, key) =>
          key === 'href'
            ? pathToFileURL(file).href
            : key === 'protocol'
              ? 'file:'
              : key === 'hostname'
                ? ''
                : key === 'pathname'
                  ? file
                  : undefined,
      },
    );
    expect(settlePath(proxy)).toBe(file);
  });

  it('sees an href that is only on a prototype', () => {
    const file = resolve('package.json');
    const child = Object.create({
      href: pathToFileURL(file).href,
      protocol: 'file:',
      hostname: '',
      pathname: file,
    }) as object;
    expect(settlePath(child)).toBe(file);
  });

  it('leaves an object that carries no path alone — a FileHandle is one', async () => {
    const handle = await fsPromises.open(resolve('package.json'), 'r');
    try {
      expect(settlePath(handle)).toBe(handle);
    } finally {
      await handle.close();
    }
    const plain = { nothing: 'here' };
    expect(settlePath(plain)).toBe(plain);
  });

  it('settles each pattern of a list', () => {
    const lying = Buffer.from('/home/nobody/.ssh/*');
    lying.toString = () => '/tmp/*';
    const list = settlePath(['a/*', lying]) as unknown[];

    expect(list[0]).toBe('a/*');
    expect(decodePath(list[1] as Uint8Array)).toBe('/home/nobody/.ssh/*');
  });
});

describe('settleList', () => {
  it('reads each element once', () => {
    const source = ['shown'];
    Object.defineProperty(source, 0, { get: changing('shown', 'run'), enumerable: true });
    const settled = settleList(source) as unknown[];

    expect(settled).toEqual(['shown']);
    expect(settled[0]).toBe('shown'); // and again: still the first answer
  });

  it('keeps symbol-keyed marks, which Node uses on its own arrays', () => {
    const mark = Symbol('normalised');
    const source: unknown[] = [{ port: 1 }, null];
    (source as unknown as Record<symbol, unknown>)[mark] = true;
    const settled = settleList(source) as unknown as Record<symbol, unknown>;

    expect(settled[mark]).toBe(true);
  });

  it('returns anything that is not an array untouched', () => {
    const bag = { a: 1 };
    expect(settleList(bag)).toBe(bag);
    expect(settleList('x')).toBe('x');
  });
});

describe('settleStrings', () => {
  it('turns an object argument into the string the child would be given', () => {
    const settled = settleStrings([
      '-c',
      { toString: changing('echo shown', 'echo run') },
    ]);
    expect(settled).toEqual(['-c', 'echo shown']);
  });
});

describe('settleBag', () => {
  it('reads each property once, getters included', () => {
    const options = { port: 9 };
    Object.defineProperty(options, 'host', {
      get: changing('allowed.invalid', 'other.invalid'),
      enumerable: true,
    });
    const bag = settleBag(options) as Record<string, unknown>;

    expect(bag['host']).toBe('allowed.invalid');
    expect(bag['host']).toBe('allowed.invalid');
    expect(bag['port']).toBe(9);
  });

  it('copies inherited properties, so a getter on a prototype is settled as well', () => {
    const parent = {};
    Object.defineProperty(parent, 'host', {
      get: changing('allowed.invalid', 'other.invalid'),
      enumerable: true,
    });
    const bag = settleBag(Object.create(parent)) as Record<string, unknown>;

    expect(bag['host']).toBe('allowed.invalid');
    expect(bag['host']).toBe('allowed.invalid');
  });

  it('has no prototype left to look anything up on', () => {
    expect(Object.getPrototypeOf(settleBag({ a: 1 }))).toBe(null);
  });

  it('visits with for…in what the original would have', () => {
    class Options {
      own = 1;
      get hidden(): number {
        return 2;
      }
    }
    const child = Object.create({ inherited: 3 }) as Record<string, unknown>;
    child['own'] = 1;

    const keys = (value: object): string[] => {
      const seen: string[] = [];
      for (const key in value) {
        seen.push(key);
      }
      return seen.sort();
    };
    expect(keys(settleBag(child) as object)).toEqual(keys(child));
    expect(keys(settleBag(new Options()) as object)).toEqual(['own']);
  });

  it('settles a proxy into plain data', () => {
    const proxy = new Proxy(
      { host: 'x' },
      { get: changing('first.invalid', 'second.invalid') },
    );
    const bag = settleBag(proxy) as Record<string, unknown>;

    expect(bag['host']).toBe('first.invalid');
    expect(bag['host']).toBe('first.invalid');
  });

  it('leaves arrays, functions and primitives alone', () => {
    const list = [1];
    const fn = (): void => {};
    expect(settleBag(list)).toBe(list);
    expect(settleBag(fn)).toBe(fn);
    expect(settleBag(5)).toBe(5);
  });
});

describe('settleAsBag', () => {
  it('flattens an array that is being used as an options object', () => {
    const decoy = [{ host: 'allowed.invalid', port: 1 }] as unknown as Record<
      string,
      unknown
    >;
    decoy['host'] = '127.0.0.1';
    decoy['port'] = 2;
    const bag = settleAsBag(decoy) as Record<string, unknown>;

    expect(Array.isArray(bag)).toBe(false);
    expect(bag['host']).toBe('127.0.0.1');
    expect(bag['port']).toBe(2);
  });
});

describe('settleOwn', () => {
  it('copies own enumerable properties only, each once', () => {
    const options = Object.create({ inherited: true }) as Record<string, unknown>;
    Object.defineProperty(options, 'hostname', {
      get: changing('allowed.invalid', 'other.invalid'),
      enumerable: true,
    });
    const copy = settleOwn(options) as Record<string, unknown>;

    expect(copy['hostname']).toBe('allowed.invalid');
    expect(copy['hostname']).toBe('allowed.invalid');
    expect('inherited' in copy).toBe(false);
  });
});

describe('genuineHref and settleUrl', () => {
  it('reads the address a URL holds, whatever has been put on the object', () => {
    const url = new URL('https://real.invalid/a');
    Object.defineProperty(url, 'href', { value: 'https://shown.invalid/' });

    expect(genuineHref(url)).toBe('https://real.invalid/a');
  });

  it('is undefined for look-alikes and proxies', () => {
    expect(genuineHref({ href: 'https://x.invalid/' })).toBe(undefined);
    expect(genuineHref(new Proxy(new URL('https://x.invalid/'), {}))).toBe(undefined);
    expect(genuineHref('https://x.invalid/')).toBe(undefined);
  });

  it('leaves a clean URL alone and replaces one that has been written on', () => {
    const clean = new URL('data:text/javascript,1');
    expect(settleUrl(clean)).toBe(clean);

    const written = new URL('file:///tmp/a.js');
    Object.defineProperty(written, 'pathname', { value: '/tmp/b.js' });
    const settled = settleUrl(written) as URL;

    expect(settled).not.toBe(written);
    expect(settled.href).toBe('file:///tmp/a.js');
    expect(Reflect.ownKeys(settled)).toHaveLength(0);
  });

  it('makes a real URL out of an object that only has an href', () => {
    const settled = settleUrl({ href: 'file:///tmp/a.js', protocol: 'file:' });
    expect(settled).toBeInstanceOf(URL);
    expect((settled as URL).href).toBe('file:///tmp/a.js');
  });
});
