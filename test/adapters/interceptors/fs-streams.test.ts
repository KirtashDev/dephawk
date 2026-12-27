import { describe, it, expect, afterEach, beforeAll, afterAll, beforeEach } from 'vitest';
import fs from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { FsInterceptor } from '../../../src/adapters/interceptors/fs.interceptor.js';
import {
  causeStacks,
  deleting,
  runDeleting,
  schedulingStack,
} from '../../../src/adapters/attribution/scheduling-context.js';
import type {
  Decision,
  Disposable,
  InterceptedCall,
} from '../../../src/application/ports.js';

// What Node finishes later: a file stream opens its file a tick after it is
// made, and a recursive `rm` or `cp` walks its tree from I/O callbacks. Both
// do it through the same `fs` members a package calls, with nobody on the
// stack. See ADR 0025.

const HERE = 'fs-streams.test';

let installed: Disposable | undefined;
let scratch: string;
let project: string;
let secret: string;
let other: string;
let plain: string;

/** A call as it was recorded, with what was on offer to explain it. */
interface Seen extends InterceptedCall {
  readonly causes: readonly string[];
  readonly scheduled: string | undefined;
}

function watch(deny = false): Seen[] {
  const seen: Seen[] = [];
  const record = (call: InterceptedCall): Decision => {
    seen.push({ ...call, causes: causeStacks(), scheduled: schedulingStack() });
    return deny ? { allow: false, reason: 'not allowed' } : { allow: true };
  };
  installed = new FsInterceptor({ projectRoot: project }).install(record);
  return seen;
}

const of = (seen: Seen[], capability: string): string[] =>
  seen.filter((call) => call.capability === capability).map((call) => call.detail);

/** Resolves when the stream closes, with the error it failed with if it did. */
const closed = (stream: NodeJS.EventEmitter): Promise<Error | null> =>
  new Promise((resolve) => {
    let failure: Error | null = null;
    stream.on('error', (error: Error) => {
      failure = error;
    });
    stream.on('close', () => {
      resolve(failure);
    });
  });

beforeAll(() => {
  scratch = realpathSync(mkdtempSync(join(tmpdir(), 'dephawk-streams-')));
  project = join(scratch, 'project');
  mkdirSync(project);
  secret = join(scratch, '.npmrc');
  other = join(scratch, '.env');
  plain = join(scratch, 'plain.txt');
});
beforeEach(() => {
  writeFileSync(secret, 'inert-fixture');
  writeFileSync(other, 'INERT=1');
  writeFileSync(plain, 'plain');
});
afterEach(() => {
  installed?.dispose();
  installed = undefined;
});
afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

describe('FsInterceptor — a file stream is one act', () => {
  it('a read stream is reported once: when it is made', async () => {
    const seen = watch();

    const stream = fs.createReadStream(secret);
    stream.resume();
    expect(await closed(stream)).toBeNull();

    expect(of(seen, 'fs.read')).toEqual([secret]);
    expect(seen[0]?.rawStack).toContain(HERE);
  });

  it('a write stream is reported once', async () => {
    const seen = watch();

    const stream = fs.createWriteStream(secret);
    stream.end('x');
    expect(await closed(stream)).toBeNull();

    expect(of(seen, 'fs.write')).toEqual([secret]);
  });

  it.skipIf(process.platform === 'win32')(
    'and so is the program it creates outside the project',
    async () => {
      const program = join(scratch, 'program');
      const seen = watch();

      const stream = fs.createWriteStream(program, { mode: 0o755 });
      stream.end('#!/bin/sh\n');
      expect(await closed(stream)).toBeNull();

      expect(of(seen, 'fs.executable')).toEqual([program]);
      expect(fs.statSync(program).mode & 0o111).not.toBe(0);
    },
  );

  it('opens a file that needed no report without one', async () => {
    const seen = watch();

    const stream = fs.createReadStream(plain);
    stream.resume();
    expect(await closed(stream)).toBeNull();

    expect(seen).toEqual([]);
  });

  it('is refused where it is made, before anything is opened', () => {
    watch(true);
    expect(() => fs.createReadStream(secret)).toThrow(/dephawk: blocked/);
    expect(() => fs.createWriteStream(secret)).toThrow(/dephawk: blocked/);
  });
});

describe('FsInterceptor — what a stream opens is judged when it opens', () => {
  it('a path changed after the stream was made is judged, and explained by its maker', async () => {
    const seen = watch();

    const stream = fs.createReadStream(secret);
    stream.path = other;
    stream.resume();
    expect(await closed(stream)).toBeNull();

    expect(of(seen, 'fs.read')).toEqual([secret, other]);
    // The second report is made from inside the runtime: the stack names
    // nobody, and the stack of the call that made the stream is on offer.
    expect(seen[1]?.rawStack).not.toContain(HERE);
    expect(seen[1]?.causes).toHaveLength(1);
    expect(seen[1]?.causes[0]).toContain(HERE);
    expect(seen[0]?.causes).toEqual([]);
  });

  it('flags changed to write are a write', async () => {
    const seen = watch();

    const stream = fs.createReadStream(secret);
    (stream as unknown as { flags: string }).flags = 'r+';
    stream.resume();
    expect(await closed(stream)).toBeNull();

    expect(of(seen, 'fs.read')).toEqual([secret]);
    expect(of(seen, 'fs.write')).toEqual([secret]);
  });

  it('a stream nobody was told about has nobody to name', async () => {
    const seen = watch();

    const stream = fs.createReadStream(plain);
    stream.path = secret;
    stream.resume();
    expect(await closed(stream)).toBeNull();

    expect(of(seen, 'fs.read')).toEqual([secret]);
    expect(seen[0]?.causes).toEqual([]);
  });

  it('is refused then, and the stream fails with the refusal', async () => {
    const target = join(scratch, '.netrc');
    watch(true);

    const stream = fs.createWriteStream(plain + '.out');
    stream.path = target;
    const failure = await closed(stream);

    expect(failure?.message).toMatch(/dephawk: blocked fs\.write/);
    expect(fs.existsSync(target)).toBe(false);
  });

  it('what one stream was allowed is not another stream’s', async () => {
    const seen = watch();

    const first = fs.createReadStream(secret);
    const second = fs.createReadStream(plain);
    second.path = secret;
    first.resume();
    second.resume();
    await Promise.all([closed(first), closed(second)]);

    expect(of(seen, 'fs.read')).toEqual([secret, secret]);
  });
});

describe('FsInterceptor — the stream classes are the functions without the function', () => {
  /** A stream class as Node has it: called with a path, with `new` or without. */
  type StreamClass = (new (path: string, options?: object) => fs.ReadStream) &
    ((path: string, options?: object) => fs.ReadStream);
  // Read when used, not when this file loads: the interceptor replaces them.
  const classes = fs as unknown as Record<string, StreamClass | undefined>;
  const named = (name: string): StreamClass => {
    const Class = classes[name];
    if (Class === undefined) {
      throw new Error(`no fs.${name}`);
    }
    return Class;
  };

  it('new fs.ReadStream and new fs.WriteStream are judged where they are called', () => {
    const seen = watch(true);

    expect(() => new (named('ReadStream'))(secret)).toThrow(/dephawk: blocked fs\.read/);
    expect(() => new (named('WriteStream'))(secret)).toThrow(
      /dephawk: blocked fs\.write/,
    );

    expect(seen.map((call) => call.capability)).toEqual(['fs.read', 'fs.write']);
    expect(seen.every((call) => call.rawStack.includes(HERE))).toBe(true);
  });

  it('so is the class called without new, extended, and applied to an object', () => {
    watch(true);
    const ReadStream = named('ReadStream');
    const WriteStream = named('WriteStream');

    expect(() => ReadStream(secret)).toThrow(/dephawk: blocked/);

    class Mine extends WriteStream {}
    expect(() => new Mine(secret)).toThrow(/dephawk: blocked/);

    // graceful-fs builds its streams this way.
    function Legacy(this: object, path: string): void {
      Reflect.apply(ReadStream, this, [path]);
    }
    Legacy.prototype = Object.create(ReadStream.prototype) as object;
    expect(() => new (Legacy as unknown as new (path: string) => object)(secret)).toThrow(
      /dephawk: blocked/,
    );

    expect(() => Reflect.construct(ReadStream, [secret])).toThrow(/dephawk: blocked/);
  });

  it('the older names for them are the same classes', () => {
    watch(true);
    for (const alias of ['FileReadStream', 'FileWriteStream']) {
      const Alias = classes[alias];
      if (Alias !== undefined) {
        expect(() => new Alias(secret), alias).toThrow(/dephawk: blocked/);
      }
    }
  });

  it('a stream cannot hand back a class that judges nothing', () => {
    watch(true);
    const stream = fs.createReadStream(plain);
    stream.destroy();
    const Class = (Object.getPrototypeOf(stream) as { constructor: StreamClass })
      .constructor;

    expect(Class).toBe(fs.ReadStream);
    expect(() => new Class(secret)).toThrow(/dephawk: blocked/);
  });

  it('a stream made from the class is reported once, and works', async () => {
    const seen = watch();

    const stream = new (named('ReadStream'))(secret);
    let data = '';
    stream.on('data', (chunk) => {
      data += String(chunk);
    });
    expect(await closed(stream)).toBeNull();

    expect(data).toBe('inert-fixture');
    expect(of(seen, 'fs.read')).toEqual([secret]);
  });

  it('the old way of building one is reported once, and works', async () => {
    const seen = watch();
    const ReadStream = named('ReadStream');
    function Legacy(this: object, path: string): void {
      Reflect.apply(ReadStream, this, [path]);
    }
    Legacy.prototype = Object.create(ReadStream.prototype) as object;

    const stream = new (Legacy as unknown as new (path: string) => fs.ReadStream)(secret);
    stream.resume();
    expect(await closed(stream)).toBeNull();

    expect(of(seen, 'fs.read')).toEqual([secret]);
  });

  it('is still the class: instanceof, constructor, name', () => {
    watch();
    const stream = fs.createReadStream(plain);
    stream.destroy();
    const made = new (named('WriteStream'))(join(scratch, 'made.txt'));
    made.destroy();

    expect(stream).toBeInstanceOf(fs.ReadStream);
    expect(stream.constructor).toBe(fs.ReadStream);
    expect(made).toBeInstanceOf(fs.WriteStream);
    expect(fs.ReadStream.name).toBe('ReadStream');
    expect(fs.WriteStream.name).toBe('WriteStream');
  });

  it('everything is put back when the interceptor is removed', () => {
    const before = {
      ReadStream: fs.ReadStream,
      WriteStream: fs.WriteStream,
      readConstruct: (fs.ReadStream.prototype as { _construct?: unknown })._construct,
      writeConstruct: (fs.WriteStream.prototype as { _construct?: unknown })._construct,
    };
    watch();
    expect(fs.ReadStream).not.toBe(before.ReadStream);
    expect(fs.WriteStream).not.toBe(before.WriteStream);

    installed?.dispose();
    installed = undefined;

    expect(fs.ReadStream).toBe(before.ReadStream);
    expect(fs.WriteStream).toBe(before.WriteStream);
    expect(fs.ReadStream.prototype.constructor).toBe(before.ReadStream);
    expect(fs.WriteStream.prototype.constructor).toBe(before.WriteStream);
    expect((fs.ReadStream.prototype as { _construct?: unknown })._construct).toBe(
      before.readConstruct,
    );
    expect((fs.WriteStream.prototype as { _construct?: unknown })._construct).toBe(
      before.writeConstruct,
    );
  });
});

describe('FsInterceptor — deleting a directory is judged on the directory', () => {
  /** A mundane directory with two entries whose names are secrets'. */
  const tree = (): string => {
    const dir = mkdtempSync(join(scratch, 'tree-'));
    mkdirSync(join(dir, 'sub'));
    writeFileSync(join(dir, 'sub', '.npmrc'), 'inert-fixture');
    writeFileSync(join(dir, '.env'), 'INERT=1');
    writeFileSync(join(dir, 'plain.txt'), 'x');
    return dir;
  };

  it('rm with a callback says nothing about what is inside', async () => {
    const dir = tree();
    const seen = watch();

    await new Promise<void>((done, failed) => {
      fs.rm(dir, { recursive: true }, (error) => {
        if (error) {
          failed(error);
        } else {
          done();
        }
      });
    });

    expect(seen).toEqual([]);
    expect(fs.existsSync(dir)).toBe(false);
  });

  it('nor does the promise form, nor the synchronous one', async () => {
    const [first, second] = [tree(), tree()];
    const seen = watch();

    await fs.promises.rm(first, { recursive: true });
    // Back in the caller's own turn, nothing of the delete is left.
    expect(deleting()).toBeUndefined();
    expect(schedulingStack()).toBeUndefined();
    fs.rmSync(second, { recursive: true });

    expect(seen).toEqual([]);
    expect(fs.existsSync(first)).toBe(false);
    expect(fs.existsSync(second)).toBe(false);
  });

  it('a directory that is itself worth reporting is reported, once', async () => {
    const dir = join(scratch, '.aws');
    mkdirSync(dir);
    writeFileSync(join(dir, 'credentials'), 'inert-fixture');
    const seen = watch();

    await fs.promises.rm(dir, { recursive: true });

    expect(of(seen, 'fs.write')).toEqual([dir]);
    expect(seen[0]?.rawStack).toContain(HERE);
  });

  it('refused on the directory, nothing inside it is touched', () => {
    const dir = join(scratch, '.ssh');
    mkdirSync(dir);
    writeFileSync(join(dir, 'id_fixture'), 'inert-fixture');
    watch(true);

    expect(() => {
      fs.rm(dir, { recursive: true }, () => undefined);
    }).toThrow(/dephawk: blocked/);
    expect(() => fs.promises.rm(dir, { recursive: true })).toThrow(/dephawk: blocked/);
    installed?.dispose();
    installed = undefined;

    expect(fs.existsSync(join(dir, 'id_fixture'))).toBe(true);
    rmSync(dir, { recursive: true });
  });

  it('the callback is the caller’s again, not part of the delete', async () => {
    const dir = tree();
    const seen = watch();

    const inCallback = await new Promise<{
      deleting: readonly string[] | undefined;
      scheduled: string | undefined;
    }>((done) => {
      fs.rm(dir, { recursive: true }, () => {
        // A write made from here is the caller's, wherever it lands.
        fs.writeFileSync(join(scratch, '.netrc'), 'inert-fixture');
        done({ deleting: deleting(), scheduled: schedulingStack() });
      });
    });

    expect(inCallback).toEqual({ deleting: undefined, scheduled: undefined });
    expect(of(seen, 'fs.write')).toEqual([join(scratch, '.netrc')]);
    expect(seen[0]?.rawStack).toContain(HERE);
    rmSync(join(scratch, '.netrc'));
  });

  it('only removing is the delete: a write inside the directory meanwhile is judged', () => {
    const dir = tree();
    const seen = watch();
    // What a package could do if it had put a function of its own where the
    // runtime's walk calls `fs`: run inside the delete.
    const original = fs.readdirSync;
    let planted = false;
    fs.readdirSync = ((...args: unknown[]) => {
      if (!planted && deleting() !== undefined) {
        planted = true;
        fs.writeFileSync(join(dir, '.netrc'), 'inert-fixture');
        fs.unlinkSync(join(dir, '.env'));
      }
      return Reflect.apply(original, fs, args) as unknown;
    }) as typeof fs.readdirSync;
    try {
      runDeleting([dir], () => {
        fs.readdirSync(dir);
      });
    } finally {
      fs.readdirSync = original;
    }

    expect(planted).toBe(true);
    expect(of(seen, 'fs.write')).toEqual([join(dir, '.netrc')]);
    rmSync(dir, { recursive: true });
  });

  it('a delete that is not recursive is one call, as before', async () => {
    const seen = watch();

    await fs.promises.rm(other);
    expect(deleting()).toBeUndefined();

    expect(of(seen, 'fs.write')).toEqual([other]);
  });
});

describe('FsInterceptor — a copy’s entries are the caller’s', () => {
  it('what the runtime copies later is explained by the call that asked', async () => {
    const source = mkdtempSync(join(scratch, 'copy-'));
    writeFileSync(join(source, '.npmrc'), 'inert-fixture');
    const target = `${source}-copy`;
    const seen = watch();

    await new Promise<void>((done, failed) => {
      fs.cp(source, target, { recursive: true }, (error) => {
        if (error) {
          failed(error);
        } else {
          done();
        }
      });
    });

    expect(fs.readFileSync(join(target, '.npmrc'), 'utf8')).toBe('inert-fixture');
    const aboutTheCopy = seen.filter((call) => call.detail.includes('copy-'));
    expect(aboutTheCopy.length).toBeGreaterThan(0);
    // Each is either made with the caller on the stack, or — from the
    // runtime's own walk — carries the stack of the call that started it.
    for (const call of aboutTheCopy) {
      const named = call.rawStack.includes(HERE) || call.scheduled?.includes(HERE);
      expect(named, `${call.capability} ${call.detail}`).toBe(true);
    }
  });

  it('the callback of a copy is the caller’s again', async () => {
    const source = mkdtempSync(join(scratch, 'copy-'));
    writeFileSync(join(source, 'plain.txt'), 'x');
    watch();

    const scheduled = await new Promise<string | undefined>((done) => {
      fs.cp(source, `${source}-copy`, { recursive: true }, () => {
        done(schedulingStack());
      });
    });

    expect(scheduled).toBeUndefined();
  });
});
