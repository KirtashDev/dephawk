/**
 * Recognising a secret inside outbound data without keeping the secret.
 *
 * Everything else dephawk reports about exfiltration is circumstantial: a
 * package read `.npmrc`, and later the same package opened a connection. That
 * is a strong hint and it is not proof, and it says nothing when the reader and
 * the sender are different packages, or when the destination is one the package
 * is allowed to reach. This index is what turns the hint into a fact: *these
 * bytes of that secret were in the data written to that socket*.
 *
 * A registered secret is cut into overlapping {@link GRAM}-byte windows and
 * only two 32-bit hashes of each window are kept. Outbound data is hashed with
 * the same rolling function, one multiply per byte, and a window that matches
 * both hashes is a sighting. The value itself is never stored — not in the
 * table, not in a match.
 *
 * A secret rarely leaves as-is, so each one is registered in the forms an
 * exfiltration script produces without thinking: as written, base64 (at all
 * three byte alignments, and in the URL-safe alphabet), hex in both cases, and
 * percent-encoded. That is the whole list, and it is a list: a payload that
 * XORs, reverses, compresses or encrypts the value before sending it is not
 * recognised here. Those need the transform itself to be watched, or isolation
 * outside the process.
 *
 * Pure: no Node, no I/O. Hashes are not keyed, deliberately — the table lives
 * in the same process as the values it describes, so there is nobody to hide
 * them from who cannot already read the originals.
 */

/** Window length in bytes. */
export const GRAM = 12;

/**
 * Every `STRIDE`-th window of a registered form is kept (plus its last one).
 * Matching slides over outbound data a byte at a time, so sampling the
 * registered side costs no alignment — only {@link MIN_DETECTABLE}.
 */
export const STRIDE = 4;

/**
 * The shortest contiguous run of a registered form that is guaranteed to be
 * recognised. A secret leaked in pieces shorter than this, with other bytes in
 * between, goes unseen.
 */
export const MIN_DETECTABLE = GRAM + STRIDE - 1;

/** How many windows the index holds before it stops accepting secrets. */
export const MAX_WINDOWS = 1 << 16;

/** How a recognised secret was written in the data it was found in. */
export type Encoding = 'plain' | 'base64' | 'base32' | 'hex' | 'url';

/** One registered secret recognised in one scan. */
export interface FingerprintMatch {
  /** The name it was registered under — `env:NPM_TOKEN`. Never the value. */
  readonly label: string;
  readonly encoding: Encoding;
  /** Distinct registered windows of this form that were seen. */
  readonly seen: number;
  /** Registered windows the form has; `seen === of` is the whole secret. */
  readonly of: number;
}

/**
 * The tail of a stream, kept between writes so a secret split across two of
 * them is still one run of bytes. One per socket; create with
 * {@link createCarry}.
 */
export interface ScanCarry {
  readonly bytes: Uint8Array;
  length: number;
}

export function createCarry(): ScanCarry {
  return { bytes: new Uint8Array(GRAM - 1), length: 0 };
}

const NONE: readonly FingerprintMatch[] = Object.freeze([]);

// Two independent polynomial hashes over a window. Odd multipliers; the second
// is only computed for a window the first one already matched.
const B1 = 0x01000193;
const B2 = 0x2c9277b5;
const MIX = 0x9e3779b1;

/**
 * Size of the block bitmap, in bits. 64 KiB: with a few hundred windows
 * registered, about one block in a hundred of unrelated data is a false "known"
 * and the scan skips nearly everywhere; with the index full it still skips half
 * the time.
 */
const BLOCK_BITS = 19;
const BLOCK_SHIFT = 32 - BLOCK_BITS;

const INITIAL_SLOTS = 1 << 10;

interface Form {
  readonly label: number;
  readonly encoding: Encoding;
  windows: number;
}

export class FingerprintIndex {
  private labels: string[] = [];
  private labelIds = new Map<string, number>();
  private forms: Form[] = [];
  /** What has been registered, as `label` + two hashes — never the value. */
  private registered = new Set<string>();

  // Entry `e` (1-based; 0 means an empty slot) is one window of one form.
  private entryHash: number[] = [0];
  private entryCheck: number[] = [0];
  private entryForm: number[] = [0];

  // Open addressing over `entryHash`, linear probing, at most a quarter full.
  private slots = new Int32Array(INITIAL_SLOTS);
  private shift = 32 - Math.log2(INITIAL_SLOTS);

  /**
   * One bit per 4-byte block that occurs anywhere in a registered window —
   * what lets a scan skip. Allocated with the first secret.
   */
  private blocks: Uint8Array | null = null;

  /** Scratch for the bytes either side of the seam between two writes. */
  private readonly seam = new Uint8Array((GRAM - 1) * 2);

  /** How many windows are registered. Zero means {@link scan} does nothing. */
  get windows(): number {
    return this.entryHash.length - 1;
  }

  /** Whether the index has stopped accepting secrets. */
  get full(): boolean {
    return this.windows >= MAX_WINDOWS;
  }

  /**
   * Register `secret` under `label`. Returns false when nothing was added —
   * too short to recognise, already registered, or the index is full.
   */
  add(label: string, secret: string): boolean {
    if (secret.length < GRAM || this.full) {
      return false;
    }
    const plain = utf8(secret);
    const identity = `${label}\u0000${hashAll(plain, B1)}:${hashAll(plain, B2)}`;
    if (this.registered.has(identity)) {
      return false;
    }
    this.registered.add(identity);

    let labelId = this.labelIds.get(label);
    if (labelId === undefined) {
      labelId = this.labels.length;
      this.labels.push(label);
      this.labelIds.set(label, labelId);
    }

    const before = this.windows;
    for (const [encoding, bytes] of formsOf(secret, plain)) {
      this.addForm(labelId, encoding, bytes);
    }
    return this.windows > before;
  }

  /** Forget everything. */
  clear(): void {
    this.labels = [];
    this.labelIds = new Map();
    this.forms = [];
    this.registered = new Set();
    this.entryHash = [0];
    this.entryCheck = [0];
    this.entryForm = [0];
    this.slots = new Int32Array(INITIAL_SLOTS);
    this.shift = 32 - Math.log2(INITIAL_SLOTS);
    this.blocks = null;
  }

  /**
   * The registered secrets found in `data`.
   *
   * With a `carry`, `data` is treated as the continuation of the stream the
   * carry belongs to, and the carry is advanced past it. Allocates nothing
   * unless something matches.
   *
   * Most of `data` is never hashed. A window can only match where every
   * 4-byte block inside it is one that some registered window contains, so the
   * scan tests one block and, when it is not, moves on by `GRAM - 3` bytes at
   * once — the multi-pattern skip of Wu and Manber. Only where a block is
   * known is a window hashed and looked up.
   */
  scan(data: string | Uint8Array, carry?: ScanCarry): readonly FingerprintMatch[] {
    const length = data.length;
    if (this.blocks === null || length === 0) {
      return NONE;
    }
    let hits: number[] | null = null;

    if (carry !== undefined && carry.length > 0) {
      // Windows that straddle the previous write and this one.
      const seam = this.seam;
      const head = Math.min(length, GRAM - 1);
      seam.set(carry.bytes.subarray(0, carry.length));
      for (let i = 0; i < head; i++) {
        seam[carry.length + i] = byteAt(data, i);
      }
      hits = this.scanBytes(seam, carry.length + head, hits);
    }

    hits =
      typeof data === 'string'
        ? this.scanText(data, hits)
        : this.scanBytes(data, length, hits);

    if (carry !== undefined) {
      advance(carry, data);
    }
    return hits === null ? NONE : this.summarize(hits);
  }

  private scanBytes(
    bytes: Uint8Array,
    length: number,
    found: number[] | null,
  ): number[] | null {
    const blocks = this.blocks as Uint8Array;
    let hits = found;
    let i = GRAM - 1; // the last byte of the window under test
    while (i < length) {
      const block =
        (bytes[i] as number) |
        ((bytes[i - 1] as number) << 8) |
        ((bytes[i - 2] as number) << 16) |
        ((bytes[i - 3] as number) << 24);
      const bit = Math.imul(block, MIX) >>> BLOCK_SHIFT;
      if (((blocks[bit >>> 3] as number) & (1 << (bit & 7))) === 0) {
        i += GRAM - 3;
        continue;
      }
      let hash = 0;
      for (let j = i - GRAM + 1; j <= i; j++) {
        hash = (Math.imul(hash, B1) + (bytes[j] as number)) | 0;
      }
      const entry = this.lookup(hash);
      if (entry !== 0) {
        let check = 0;
        for (let j = i - GRAM + 1; j <= i; j++) {
          check = (Math.imul(check, B2) + (bytes[j] as number) + 1) | 0;
        }
        hits = this.collect(entry, hash, check, hits);
      }
      i += 1;
    }
    return hits;
  }

  /** {@link scanBytes} over a string's code units, without copying it. */
  private scanText(text: string, found: number[] | null): number[] | null {
    const blocks = this.blocks as Uint8Array;
    const length = text.length;
    let hits = found;
    let i = GRAM - 1;
    while (i < length) {
      const block =
        fold(text.charCodeAt(i)) |
        (fold(text.charCodeAt(i - 1)) << 8) |
        (fold(text.charCodeAt(i - 2)) << 16) |
        (fold(text.charCodeAt(i - 3)) << 24);
      const bit = Math.imul(block, MIX) >>> BLOCK_SHIFT;
      if (((blocks[bit >>> 3] as number) & (1 << (bit & 7))) === 0) {
        i += GRAM - 3;
        continue;
      }
      let hash = 0;
      for (let j = i - GRAM + 1; j <= i; j++) {
        hash = (Math.imul(hash, B1) + fold(text.charCodeAt(j))) | 0;
      }
      const entry = this.lookup(hash);
      if (entry !== 0) {
        let check = 0;
        for (let j = i - GRAM + 1; j <= i; j++) {
          check = (Math.imul(check, B2) + fold(text.charCodeAt(j)) + 1) | 0;
        }
        hits = this.collect(entry, hash, check, hits);
      }
      i += 1;
    }
    return hits;
  }

  /** The first slot holding an entry for `hash`'s bucket, or 0. */
  private lookup(hash: number): number {
    return this.slots[Math.imul(hash, MIX) >>> this.shift] as number;
  }

  /** Every entry in the probe run from `hash`'s slot that matches both hashes. */
  private collect(
    first: number,
    hash: number,
    check: number,
    found: number[] | null,
  ): number[] | null {
    const slots = this.slots;
    const mask = slots.length - 1;
    let hits = found;
    let slot = Math.imul(hash, MIX) >>> this.shift;
    let entry = first;
    while (entry !== 0) {
      if (this.entryHash[entry] === hash && this.entryCheck[entry] === check) {
        (hits ??= []).push(entry);
      }
      slot = (slot + 1) & mask;
      entry = slots[slot] as number;
    }
    return hits;
  }

  private summarize(hits: readonly number[]): FingerprintMatch[] {
    const perForm = new Map<number, Set<number>>();
    for (const entry of hits) {
      const form = this.entryForm[entry] as number;
      const seen = perForm.get(form);
      if (seen === undefined) {
        perForm.set(form, new Set([entry]));
      } else {
        seen.add(entry);
      }
    }
    // One match per label: the form of it that was seen most completely.
    const best = new Map<number, FingerprintMatch>();
    for (const [formId, seen] of perForm) {
      const form = this.forms[formId] as Form;
      const match: FingerprintMatch = {
        label: this.labels[form.label] as string,
        encoding: form.encoding,
        seen: seen.size,
        of: form.windows,
      };
      const current = best.get(form.label);
      if (current === undefined || match.seen / match.of > current.seen / current.of) {
        best.set(form.label, match);
      }
    }
    return [...best.values()];
  }

  private addForm(label: number, encoding: Encoding, bytes: Uint8Array): void {
    if (bytes.length < GRAM) {
      return;
    }
    const form: Form = { label, encoding, windows: 0 };
    const formId = this.forms.length;
    const last = bytes.length - GRAM;
    for (let start = 0; ; start += STRIDE) {
      const at = start > last ? last : start;
      if (this.full) {
        break;
      }
      this.addWindow(formId, bytes, at);
      form.windows += 1;
      if (at === last) {
        break;
      }
    }
    if (form.windows > 0) {
      this.forms.push(form);
    }
  }

  private addWindow(form: number, bytes: Uint8Array, start: number): void {
    let hash = 0;
    let check = 0;
    for (let k = 0; k < GRAM; k++) {
      const byte = bytes[start + k] as number;
      hash = (Math.imul(hash, B1) + byte) | 0;
      check = (Math.imul(check, B2) + byte + 1) | 0;
    }
    const blocks = (this.blocks ??= new Uint8Array(1 << (BLOCK_BITS - 3)));
    for (let k = 3; k < GRAM; k++) {
      const block =
        (bytes[start + k] as number) |
        ((bytes[start + k - 1] as number) << 8) |
        ((bytes[start + k - 2] as number) << 16) |
        ((bytes[start + k - 3] as number) << 24);
      const bit = Math.imul(block, MIX) >>> BLOCK_SHIFT;
      blocks[bit >>> 3] = (blocks[bit >>> 3] as number) | (1 << (bit & 7));
    }
    const entry = this.entryHash.length;
    this.entryHash.push(hash);
    this.entryCheck.push(check);
    this.entryForm.push(form);
    if (entry * 4 > this.slots.length) {
      this.grow();
    } else {
      this.place(entry);
    }
  }

  private place(entry: number): void {
    const mask = this.slots.length - 1;
    let slot = Math.imul(this.entryHash[entry] as number, MIX) >>> this.shift;
    while (this.slots[slot] !== 0) {
      slot = (slot + 1) & mask;
    }
    this.slots[slot] = entry;
  }

  private grow(): void {
    const size = this.slots.length * 2;
    this.slots = new Int32Array(size);
    this.shift = 32 - Math.log2(size);
    for (let entry = 1; entry < this.entryHash.length; entry++) {
      this.place(entry);
    }
  }
}

/**
 * A UTF-16 code unit as the byte a scan hashes. ASCII is itself, so a string
 * and its UTF-8 bytes hash alike for every secret that is ASCII — which is
 * nearly all of them. The rest are registered a second time, folded.
 */
function fold(unit: number): number {
  return unit < 256 ? unit : (unit ^ (unit >>> 8)) & 0xff;
}

function byteAt(data: string | Uint8Array, index: number): number {
  return typeof data === 'string'
    ? fold(data.charCodeAt(index))
    : (data[index] as number);
}

/** Leave the last `GRAM - 1` bytes of the stream in the carry. */
function advance(carry: ScanCarry, data: string | Uint8Array): void {
  const keep = GRAM - 1;
  const length = data.length;
  if (length >= keep) {
    for (let k = 0; k < keep; k++) {
      carry.bytes[k] = byteAt(data, length - keep + k);
    }
    carry.length = keep;
    return;
  }
  // Shorter than the carry: slide what is there and append.
  const total = Math.min(keep, carry.length + length);
  const drop = carry.length + length - total;
  carry.bytes.copyWithin(0, drop, carry.length);
  const kept = carry.length - drop;
  for (let k = 0; k < length; k++) {
    carry.bytes[kept + k] = byteAt(data, k);
  }
  carry.length = total;
}

function hashAll(bytes: Uint8Array, base: number): number {
  let hash = 0;
  for (const byte of bytes) {
    hash = (Math.imul(hash, base) + byte + 1) | 0;
  }
  return hash;
}

/** Every way `secret` is registered: the encoding, and its bytes in it. */
function formsOf(secret: string, plain: Uint8Array): [Encoding, Uint8Array][] {
  const forms: [Encoding, Uint8Array][] = [['plain', plain]];
  const seen = new Set<string>([secret]);
  const push = (encoding: Encoding, text: string): void => {
    if (!seen.has(text)) {
      seen.add(text);
      forms.push([encoding, ascii(text)]);
    }
  };

  if (plain.length !== secret.length) {
    // Not ASCII: a string scan sees folded code units, not these UTF-8 bytes.
    const folded = new Uint8Array(secret.length);
    for (let i = 0; i < secret.length; i++) {
      folded[i] = fold(secret.charCodeAt(i));
    }
    forms.push(['plain', folded]);
  }

  for (let offset = 0; offset < 3; offset++) {
    const encoded = base64Aligned(plain, offset);
    push('base64', encoded);
    push('base64', encoded.replace(/\+/g, '-').replace(/\//g, '_'));
  }
  // Upper case only — what an encoder emits. A hostname, where case does not
  // survive, is scanned in both cases by its caller instead of registered twice.
  for (let offset = 0; offset < 5; offset++) {
    push('base32', base32Aligned(plain, offset));
  }
  const hex = toHex(plain);
  push('hex', hex);
  push('hex', hex.toUpperCase());
  push('url', percentEncode(plain));
  return forms;
}

function ascii(text: string): Uint8Array {
  const bytes = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) {
    bytes[i] = text.charCodeAt(i) & 0xff;
  }
  return bytes;
}

/**
 * UTF-8, by hand. `TextEncoder` would do — and is a global a monitored program
 * can replace before a secret is registered.
 */
function utf8(text: string): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < text.length; i++) {
    let code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
      const low = text.charCodeAt(i + 1);
      if (low >= 0xdc00 && low <= 0xdfff) {
        code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
        i += 1;
      }
    }
    if (code < 0x80) {
      out.push(code);
    } else if (code < 0x800) {
      out.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else if (code < 0x10000) {
      out.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    } else {
      out.push(
        0xf0 | (code >> 18),
        0x80 | ((code >> 12) & 0x3f),
        0x80 | ((code >> 6) & 0x3f),
        0x80 | (code & 0x3f),
      );
    }
  }
  return Uint8Array.from(out);
}

const BASE64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/**
 * The base64 characters that `bytes` produces when it sits `offset` bytes into
 * whatever is being encoded — only the characters decided by `bytes` alone.
 *
 * Base64 packs three bytes into four characters, so the same secret encodes to
 * three unrelated-looking strings depending on where it starts. A character
 * that straddles the edge also depends on the neighbouring byte, which is
 * unknown, so it is left out.
 */
function base64Aligned(bytes: Uint8Array, offset: number): string {
  const padded = new Uint8Array(offset + bytes.length + 2);
  padded.set(bytes, offset);
  const totalBits = (offset + bytes.length) * 8;
  const first = Math.ceil((offset * 8) / 6);
  const end = Math.floor(totalBits / 6);
  let out = '';
  for (let index = first; index < end; index++) {
    const bit = index * 6;
    const byte = bit >> 3;
    const word =
      ((padded[byte] as number) << 16) |
      ((padded[byte + 1] as number) << 8) |
      (padded[byte + 2] as number);
    out += BASE64[(word >> (18 - (bit & 7))) & 0x3f];
  }
  return out;
}

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/**
 * {@link base64Aligned} for base32: five bits a character, so the secret can
 * sit at five different offsets within a group.
 */
function base32Aligned(bytes: Uint8Array, offset: number): string {
  const padded = new Uint8Array(offset + bytes.length + 1);
  padded.set(bytes, offset);
  const totalBits = (offset + bytes.length) * 8;
  const first = Math.ceil((offset * 8) / 5);
  const end = Math.floor(totalBits / 5);
  let out = '';
  for (let index = first; index < end; index++) {
    const bit = index * 5;
    const byte = bit >> 3;
    const word = ((padded[byte] as number) << 8) | (padded[byte + 1] as number);
    out += BASE32[(word >> (11 - (bit & 7))) & 0x1f];
  }
  return out;
}

const HEX = '0123456789abcdef';

function toHex(bytes: Uint8Array): string {
  let out = '';
  for (const byte of bytes) {
    out += (HEX[byte >> 4] as string) + (HEX[byte & 15] as string);
  }
  return out;
}

/** `encodeURIComponent`, over bytes, without the replaceable global. */
function percentEncode(bytes: Uint8Array): string {
  let out = '';
  for (const byte of bytes) {
    const unreserved =
      (byte >= 0x30 && byte <= 0x39) ||
      (byte >= 0x41 && byte <= 0x5a) ||
      (byte >= 0x61 && byte <= 0x7a) ||
      byte === 0x2d ||
      byte === 0x2e ||
      byte === 0x5f ||
      byte === 0x7e;
    out += unreserved
      ? String.fromCharCode(byte)
      : `%${(HEX[byte >> 4] as string).toUpperCase()}${(HEX[byte & 15] as string).toUpperCase()}`;
  }
  return out;
}
