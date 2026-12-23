import { describe, it, expect } from 'vitest';
import {
  FingerprintIndex,
  GRAM,
  MIN_DETECTABLE,
  createCarry,
} from '../../src/domain/fingerprint.js';

// Fabricated, never a real credential.
const TOKEN = 'q7Zk2mXv9Lp4Rt8Wn3Bc6Yd1Hs5Jf0Ga';
const OTHER = 'M4tTn8VwQ2xKc6Pz0Rj5Ls9Hd3Gb7Yf1';

function indexOf(...secrets: [string, string][]): FingerprintIndex {
  const index = new FingerprintIndex();
  for (const [label, secret] of secrets) {
    index.add(label, secret);
  }
  return index;
}

function labels(matches: readonly { label: string }[]): string[] {
  return matches.map((match) => match.label).sort();
}

/** RFC 4648 base32, unpadded — written out so the test does not share the code under test. */
function base32(text: string): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const byte of Buffer.from(text)) {
    bits += byte.toString(2).padStart(8, '0');
  }
  let out = '';
  for (let i = 0; i < bits.length; i += 5) {
    out += alphabet[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)];
  }
  return out;
}

describe('FingerprintIndex', () => {
  it('finds nothing with nothing registered', () => {
    expect(new FingerprintIndex().scan(`Authorization: Bearer ${TOKEN}`)).toEqual([]);
  });

  it('finds a registered secret inside a string, and names it by its label', () => {
    const index = indexOf(['env:API_TOKEN', TOKEN]);

    const matches = index.scan(
      `POST / HTTP/1.1\r\nAuthorization: Bearer ${TOKEN}\r\n\r\n`,
    );

    expect(matches).toHaveLength(1);
    expect(matches[0]).toMatchObject({ label: 'env:API_TOKEN', encoding: 'plain' });
    expect(matches[0]?.seen).toBe(matches[0]?.of); // the whole secret
  });

  it('finds it in bytes exactly as in a string', () => {
    const index = indexOf(['env:API_TOKEN', TOKEN]);

    expect(labels(index.scan(new TextEncoder().encode(`x=${TOKEN}&y=1`)))).toEqual([
      'env:API_TOKEN',
    ]);
  });

  it('does not match data that merely looks similar', () => {
    const index = indexOf(['env:API_TOKEN', TOKEN]);

    expect(index.scan(`Authorization: Bearer ${OTHER}`)).toEqual([]);
    expect(index.scan(TOKEN.split('').reverse().join(''))).toEqual([]);
    expect(index.scan('a'.repeat(4096))).toEqual([]);
  });

  it('never returns the value, only the label', () => {
    const index = indexOf(['env:API_TOKEN', TOKEN]);

    const serialized = JSON.stringify(index.scan(`token=${TOKEN}`));

    expect(serialized).not.toContain(TOKEN);
    expect(serialized).not.toContain(TOKEN.slice(0, GRAM));
  });

  it('does not hold the value anywhere in its own state', () => {
    const index = indexOf(['env:API_TOKEN', TOKEN]);

    // Everything reachable from the index, as text.
    const state = JSON.stringify(index, (_key, value: unknown) =>
      value instanceof Map
        ? [...value.entries()]
        : value instanceof Set
          ? [...value]
          : ArrayBuffer.isView(value)
            ? Array.from(value as unknown as ArrayLike<number>)
            : value,
    );

    expect(state).not.toContain(TOKEN);
    expect(state).not.toContain(TOKEN.slice(0, GRAM));
    expect(state).toContain('env:API_TOKEN'); // …but it does know what it is called
  });

  describe('encodings', () => {
    const index = indexOf(['env:API_TOKEN', TOKEN]);

    it.each([0, 1, 2])('base64, %i bytes into the encoded data', (offset) => {
      const encoded = Buffer.from(`${'p'.repeat(offset)}${TOKEN}:trailer`).toString(
        'base64',
      );

      const matches = index.scan(`{"d":"${encoded}"}`);

      expect(matches).toHaveLength(1);
      expect(matches[0]).toMatchObject({ label: 'env:API_TOKEN', encoding: 'base64' });
    });

    it.each([0, 1, 2, 3, 4])('base32, %i bytes into the encoded data', (offset) => {
      const encoded = base32(`${'p'.repeat(offset)}${TOKEN}:trailer`);

      const matches = index.scan(`q=${encoded}`);

      expect(matches).toHaveLength(1);
      expect(matches[0]).toMatchObject({ label: 'env:API_TOKEN', encoding: 'base32' });
    });

    it('URL-safe base64', () => {
      // A secret whose base64 contains both `+` and `/`.
      const secret = 'k>>?k>>?zz~~zz~~ab>>?cd~~';
      const local = indexOf(['env:ODD', secret]);
      const standard = Buffer.from(secret).toString('base64');
      expect(standard).toMatch(/[+/]/);

      const urlSafe = standard.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

      expect(labels(local.scan(`https://x.example/?d=${urlSafe}`))).toEqual(['env:ODD']);
    });

    it('hex, either case', () => {
      const hex = Buffer.from(TOKEN).toString('hex');

      expect(index.scan(`id=${hex}`)[0]).toMatchObject({ encoding: 'hex' });
      expect(labels(index.scan(`id=${hex.toUpperCase()}`))).toEqual(['env:API_TOKEN']);
    });

    it('percent-encoding', () => {
      const secret = 'p@ss/w0rd+with=odd&chars!!';
      const local = indexOf(['env:DB_PASSWORD', secret]);

      const matches = local.scan(`https://x.example/?p=${encodeURIComponent(secret)}`);

      expect(matches[0]).toMatchObject({ label: 'env:DB_PASSWORD', encoding: 'url' });
    });

    it('a non-ASCII secret, as a string and as its UTF-8 bytes', () => {
      const secret = 'contraseña-señor-ñandú-2026';
      const local = indexOf(['env:CLAVE', secret]);

      expect(labels(local.scan(`clave=${secret}`))).toEqual(['env:CLAVE']);
      expect(labels(local.scan(new TextEncoder().encode(`clave=${secret}`)))).toEqual([
        'env:CLAVE',
      ]);
    });

    it('is not fooled into a match by an encoding of something else', () => {
      const encoded = Buffer.from(OTHER).toString('base64');

      expect(index.scan(encoded)).toEqual([]);
    });
  });

  describe('partial leaks', () => {
    const index = indexOf(['env:API_TOKEN', TOKEN]);

    it(`recognises any ${MIN_DETECTABLE}-byte run of the secret`, () => {
      for (let start = 0; start + MIN_DETECTABLE <= TOKEN.length; start++) {
        const piece = TOKEN.slice(start, start + MIN_DETECTABLE);
        const matches = index.scan(`...${piece}...`);
        expect(labels(matches), `piece at ${start}`).toEqual(['env:API_TOKEN']);
        expect(matches[0]?.seen).toBeLessThan(matches[0]?.of ?? 0);
      }
    });

    it('does not recognise a piece shorter than a window — and says so in its contract', () => {
      expect(index.scan(`...${TOKEN.slice(0, GRAM - 1)}...`)).toEqual([]);
    });
  });

  describe('across writes', () => {
    const index = indexOf(['env:API_TOKEN', TOKEN]);

    it('sees a secret split between two writes on the same stream', () => {
      const carry = createCarry();
      const first = index.scan(`Bearer ${TOKEN.slice(0, 7)}`, carry);
      const second = index.scan(`${TOKEN.slice(7)}\r\n`, carry);

      expect(first).toEqual([]);
      expect(labels(second)).toEqual(['env:API_TOKEN']);
    });

    it('sees a secret written one byte at a time', () => {
      const carry = createCarry();
      const seen = new Set<string>();
      for (const char of `x${TOKEN}x`) {
        for (const match of index.scan(char, carry)) {
          seen.add(match.label);
        }
      }

      expect([...seen]).toEqual(['env:API_TOKEN']);
    });

    it('sees it across a mix of strings and byte arrays', () => {
      const carry = createCarry();
      index.scan(TOKEN.slice(0, 10), carry);

      expect(labels(index.scan(Buffer.from(TOKEN.slice(10)), carry))).toEqual([
        'env:API_TOKEN',
      ]);
    });

    it('does not join two different streams', () => {
      const first = index.scan(TOKEN.slice(0, 16), createCarry());
      const second = index.scan(TOKEN.slice(16), createCarry());

      // Each half is long enough to be recognised alone; what must not happen
      // is one stream's tail completing a window in another.
      expect(labels(first)).toEqual(['env:API_TOKEN']);
      expect(labels(second)).toEqual(['env:API_TOKEN']);
      expect(index.scan(TOKEN.slice(0, 6), createCarry())).toEqual([]);
      expect(index.scan(TOKEN.slice(6, 12), createCarry())).toEqual([]);
    });
  });

  describe('registration', () => {
    it('refuses a secret too short to recognise', () => {
      const index = new FingerprintIndex();

      expect(index.add('env:PIN', 'short')).toBe(false);
      expect(index.windows).toBe(0);
    });

    it('registers the same secret once, however often it is offered', () => {
      const index = new FingerprintIndex();
      expect(index.add('env:API_TOKEN', TOKEN)).toBe(true);
      const windows = index.windows;

      expect(index.add('env:API_TOKEN', TOKEN)).toBe(false);
      expect(index.windows).toBe(windows);
    });

    it('reports every label a value is known by', () => {
      const index = indexOf(['env:API_TOKEN', TOKEN], ['file:/home/ci/.env', TOKEN]);

      expect(labels(index.scan(`t=${TOKEN}`))).toEqual([
        'env:API_TOKEN',
        'file:/home/ci/.env',
      ]);
    });

    it('tells two secrets in the same data apart', () => {
      const index = indexOf(['env:A', TOKEN], ['env:B', OTHER]);

      expect(labels(index.scan(`a=${TOKEN}&b=${OTHER}`))).toEqual(['env:A', 'env:B']);
      expect(labels(index.scan(`b=${OTHER}`))).toEqual(['env:B']);
    });

    it('keeps working as the table grows', () => {
      const index = new FingerprintIndex();
      const secrets: string[] = [];
      for (let i = 0; i < 300; i++) {
        // Deterministic, distinct, random-looking.
        let secret = '';
        let state = (i + 1) * 2654435761;
        for (let k = 0; k < 40; k++) {
          state = (Math.imul(state, 1103515245) + 12345) >>> 0;
          secret += 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'[
            state % 62
          ];
        }
        secrets.push(secret);
        index.add(`env:S${i}`, secret);
      }

      expect(labels(index.scan(`x=${secrets[0]}`))).toEqual(['env:S0']);
      expect(labels(index.scan(`x=${secrets[299]}`))).toEqual(['env:S299']);
      expect(index.scan('x='.padEnd(4096, 'lorem ipsum dolor sit amet '))).toEqual([]);
    });

    it('forgets everything on clear', () => {
      const index = indexOf(['env:API_TOKEN', TOKEN]);

      index.clear();

      expect(index.windows).toBe(0);
      expect(index.scan(TOKEN)).toEqual([]);
      expect(index.add('env:API_TOKEN', TOKEN)).toBe(true);
    });
  });
});
