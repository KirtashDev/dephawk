import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest';
import fs from 'node:fs';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EgressInterceptor } from '../../../src/adapters/interceptors/egress.interceptor.js';
import { EnvInterceptor } from '../../../src/adapters/interceptors/env.interceptor.js';
import { FsInterceptor } from '../../../src/adapters/interceptors/fs.interceptor.js';
import {
  scanOutbound,
  trackedWindows,
} from '../../../src/adapters/interceptors/taint.js';
import type { Disposable } from '../../../src/application/ports.js';
import { recordSpy } from './spy.js';

// The egress interceptor only recognises what the others taught it. These are
// the two places a secret enters the process after startup; each has to reach
// the fingerprint index through the real interceptor, not through a direct call
// a test happens to make.
const FILE_TOKEN = 'M4tTn8VwQ2xKc6Pz0Rj5Ls9Hd3Gb7Yf1';
const LATE_TOKEN = 'Hd3Gb7Yf1M4tTn8VwQ2xKc6Pz0Rj5Ls9';

let dir = '';
let npmrc = '';

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'dephawk-taint-'));
  npmrc = join(dir, '.npmrc');
  writeFileSync(npmrc, `//registry.example/:_authToken=npm_${FILE_TOKEN}\n`);
});

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

let installed: Disposable[] = [];
afterEach(() => {
  for (const installation of installed.reverse()) {
    installation.dispose();
  }
  installed = [];
});

function install(spy: ReturnType<typeof recordSpy>): void {
  // The order they are installed in for real: egress before env.
  installed = [
    new EgressInterceptor().install(spy.record),
    new FsInterceptor().install(spy.record),
    new EnvInterceptor().install(spy.record),
  ];
}

const labels = (data: string): string[] => scanOutbound(data).map((match) => match.label);

describe('where the fingerprint index learns its secrets', () => {
  it('from a credentials file, once a read of it was allowed', () => {
    const spy = recordSpy();
    install(spy);
    expect(labels(`x=${FILE_TOKEN}`)).toEqual([]);

    fs.readFileSync(npmrc, 'utf8');

    // Named by the path the read was recorded under.
    expect(labels(`x=${FILE_TOKEN}`)).toEqual([`file:${npmrc}`]);
    // Fingerprinting the file is not itself a second read of it.
    expect(spy.calls.filter((call) => call.capability === 'fs.read')).toHaveLength(
      spy.calls.length,
    );
  });

  it('not from a file whose read was refused', () => {
    const spy = recordSpy();
    spy.deny('not allowed');
    install(spy);

    expect(() => fs.readFileSync(npmrc, 'utf8')).toThrow(/dephawk: blocked/);

    expect(labels(`x=${FILE_TOKEN}`)).toEqual([]);
  });

  it('not from an ordinary file', () => {
    const spy = recordSpy();
    install(spy);
    const before = trackedWindows();
    const plain = join(dir, 'notes.txt');
    writeFileSync(plain, `remember: ${FILE_TOKEN}\n`);

    fs.readFileSync(plain, 'utf8');

    expect(trackedWindows()).toBe(before);
  });

  it('from a secret assigned into the environment after startup', () => {
    const spy = recordSpy();
    install(spy);

    process.env['DEPHAWK_WIRING_API_TOKEN'] = LATE_TOKEN;
    try {
      expect(labels(`Bearer ${LATE_TOKEN}`)).toEqual(['env:DEPHAWK_WIRING_API_TOKEN']);
    } finally {
      delete process.env['DEPHAWK_WIRING_API_TOKEN'];
    }
  });

  it('not from an ordinary variable assigned the same way', () => {
    const spy = recordSpy();
    install(spy);
    const before = trackedWindows();

    process.env['DEPHAWK_WIRING_BUILD_DIR'] = '/var/tmp/build/output/artifacts';
    delete process.env['DEPHAWK_WIRING_BUILD_DIR'];

    expect(trackedWindows()).toBe(before);
  });
});
