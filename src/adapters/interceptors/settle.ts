import { loadBuiltin } from './support.js';

/**
 * Settling an argument: reading it **once**, into a value its caller can no
 * longer change, and handing that same value both to the check and to the
 * built-in.
 *
 * An interceptor that looks at an argument and then passes the caller's own
 * object on has read it once, and Node reads it again. Nothing makes the two
 * reads agree. A `Buffer` with its own `toString`, an object that only looks
 * like a `URL`, a getter that answers differently the second time, an array
 * whose first element is a decoy: each let a dependency show dephawk one path,
 * host or command and give Node another — read `~/.npmrc`, write `~/.bashrc`
 * and reach a host its policy did not allow, under `--enforce`, with no event.
 * It is the bug Node's own permission model had in December 2026
 * (CVE-2026-143946: a `Buffer` path copied twice, checked on one copy and
 * opened on the other), found here by asking the same question of dephawk.
 *
 * So the rule for every interceptor: settle what you are about to judge, judge
 * the settled value, pass the settled value on. See ADR 0021.
 *
 * Everything this module calls is taken at load, before any dependency runs:
 * a check that goes through `Buffer.prototype.toString` or `Reflect.ownKeys`
 * as they are *now* can be answered by whoever replaced them.
 */

const reflectOwnKeys = Reflect.ownKeys;
const reflectGetPrototypeOf = Reflect.getPrototypeOf;
const reflectGetOwnPropertyDescriptor = Reflect.getOwnPropertyDescriptor;
const reflectDefineProperty = Reflect.defineProperty;
const reflectApply = Reflect.apply;
const isArray = Array.isArray;
const createObject = Object.create;
const Bytes = Uint8Array;

const utilTypes = (
  loadBuiltin('node:util') as {
    types?: {
      isUint8Array?(value: unknown): boolean;
      isProxy?(value: unknown): boolean;
    };
  }
).types;
const isUint8Array = utilTypes?.isUint8Array ?? ((value) => value instanceof Bytes);
const isProxy = utilTypes?.isProxy ?? (() => false);

const fileUrlToPath = (loadBuiltin('node:url') as { fileURLToPath(url: unknown): string })
  .fileURLToPath;

// `ignoreBOM` keeps a leading U+FEFF, as `Buffer#toString` does: the path Node
// opens has those three bytes in it, so the path that is judged has to as well.
const utf8 = new TextDecoder('utf-8', { ignoreBOM: true });
const utf8Decode = TextDecoder.prototype.decode;

/** Longest list worth copying; nothing real passes a million arguments. */
const LIST_LIMIT = 1_000_000;
/** Deepest prototype chain walked before giving up on an object. */
const CHAIN_LIMIT = 64;

function isObjectLike(value: unknown): value is object {
  return (typeof value === 'object' && value !== null) || typeof value === 'function';
}

function defineData(
  target: object,
  key: PropertyKey,
  value: unknown,
  enumerable: boolean,
): void {
  reflectDefineProperty(target, key, {
    value,
    enumerable,
    writable: true,
    configurable: true,
  });
}

/**
 * A fresh array holding what `value` held when this was called: its length
 * read once, each element read once. Anything that is not an array comes back
 * as it is.
 *
 * Symbol-keyed properties come along, because Node marks the arguments it has
 * already normalised for `Socket.prototype.connect` with one, and an array that
 * lost the mark would be normalised a second time.
 */
export function settleList(value: unknown): unknown {
  if (!isArray(value)) {
    return value;
  }
  const source = value as unknown[];
  const length = Math.min(Number(source.length) >>> 0, LIST_LIMIT);
  const copy: unknown[] = [];
  for (let index = 0; index < length; index += 1) {
    defineData(copy, index, source[index], true);
  }
  for (const key of reflectOwnKeys(source)) {
    if (typeof key === 'symbol') {
      defineData(copy, key, (source as unknown as Record<symbol, unknown>)[key], false);
    }
  }
  return copy;
}

/**
 * A flat copy of an options object: every property it has or inherits, read
 * once and stored as plain data on an object with no prototype. Anything that
 * is not an object (or is an array, or a function) comes back as it is.
 *
 * Inherited properties are copied too — `Object.prototype` included — because a
 * getter is just as able to change its answer from a prototype as from the
 * object, and a copy that still looked one up there would not be settled.
 * Whether a property is enumerable is kept, so `for…in` over the copy visits
 * what it would have visited over the original (which is how Node builds a
 * child's environment).
 *
 * Only for arguments an API reads named options from. A `Buffer`, a stream or
 * an `AbortSignal` is not a bag of options and would not survive this.
 */
export function settleBag(value: unknown): unknown {
  if (typeof value !== 'object' || value === null || isArray(value)) {
    return value;
  }
  return flatten(value);
}

/**
 * {@link settleBag} for an argument Node reads named options from *whatever it
 * is* — an array included. `socket.connect([decoy])` is read by Node as an
 * options object whose `host` and `port` are properties of the array.
 */
export function settleAsBag(value: unknown): unknown {
  return typeof value === 'object' && value !== null ? flatten(value) : value;
}

function flatten(value: object): Record<PropertyKey, unknown> {
  const copy = createObject(null) as Record<PropertyKey, unknown>;
  const seen = new Set<PropertyKey>();
  let link: object | null = value;
  for (let depth = 0; link !== null && depth < CHAIN_LIMIT; depth += 1) {
    for (const key of reflectOwnKeys(link)) {
      if (key === '__proto__' || seen.has(key)) {
        continue;
      }
      seen.add(key);
      const enumerable = reflectGetOwnPropertyDescriptor(link, key)?.enumerable ?? false;
      defineData(copy, key, (value as Record<PropertyKey, unknown>)[key], enumerable);
    }
    link = reflectGetPrototypeOf(link);
  }
  return copy;
}

/**
 * A copy of an object's own enumerable properties, each read once — what
 * `Object.assign({}, value)` gives, which is how `http.request` itself takes its
 * options (inherited ones are not options to it, so they are not copied here).
 */
export function settleOwn(value: unknown): unknown {
  if (typeof value !== 'object' || value === null) {
    return value;
  }
  return { ...(value as Record<PropertyKey, unknown>) };
}

/**
 * A list of strings: each element read once and, where it is not a string
 * already, turned into the one Node would make of it. An argument that is an
 * object with a `toString` is otherwise described as nothing and run as
 * whatever that method returns when the child is started.
 */
export function settleStrings(value: unknown): unknown {
  if (!isArray(value)) {
    return value;
  }
  const list = settleList(value) as unknown[];
  for (let index = 0; index < list.length; index += 1) {
    const entry = list[index];
    if (typeof entry !== 'string') {
      list[index] = toText(entry);
    }
  }
  return list;
}

/** `String(value)`, except that a symbol is left for the built-in to refuse. */
export function toText(value: unknown): unknown {
  return typeof value === 'symbol' ? value : String(value);
}

const urlHrefGetter = reflectGetOwnPropertyDescriptor(
  (globalThis as { URL?: { prototype: object } }).URL?.prototype ?? {},
  'href',
)?.get;

/**
 * The address a real `URL` holds, read through the class's own getter — which
 * refuses anything that is not one, and cannot be shadowed by a property put on
 * the object. `undefined` for everything else, look-alikes and proxies included.
 */
export function genuineHref(value: unknown): string | undefined {
  if (urlHrefGetter === undefined || typeof value !== 'object' || value === null) {
    return undefined;
  }
  try {
    const href: unknown = reflectApply(urlHrefGetter, value, []);
    return typeof href === 'string' ? href : undefined;
  } catch {
    return undefined;
  }
}

/**
 * An argument that may be a `URL` of any scheme (a worker's file can be a
 * `data:` URL, so it cannot be turned into a path). A real `URL` nothing has
 * been put on is left alone; one with properties of its own, or an object that
 * only has an `href`, is replaced by a clean `URL` of that address. Anything
 * else comes back as it is.
 */
export function settleUrl(value: unknown): unknown {
  if (!isObjectLike(value)) {
    return value;
  }
  const href = genuineHref(value);
  if (href !== undefined) {
    return hasOwnKeys(value) ? new URL(href) : value;
  }
  if (carriesNoPath(value)) {
    return value;
  }
  return new URL(String((value as { href?: unknown }).href));
}

/** Whether an object has properties of its own (a real `URL` has none). */
export function hasOwnKeys(value: object): boolean {
  return reflectOwnKeys(value).length > 0;
}

/**
 * True when there is nothing on `value` Node could read a path from: no
 * `href` anywhere on its prototype chain — which is how Node decides that an
 * object is a URL — and no proxy on that chain to answer otherwise later.
 * A `FileHandle` is one of these.
 */
function carriesNoPath(value: object): boolean {
  let link: object | null = value;
  for (let depth = 0; link !== null; depth += 1) {
    if (depth >= CHAIN_LIMIT || isProxy(link)) {
      return false;
    }
    if (reflectGetOwnPropertyDescriptor(link, 'href') !== undefined) {
      return false;
    }
    link = reflectGetPrototypeOf(link);
  }
  return true;
}

/**
 * A path argument as its caller can no longer change it.
 *
 * - A string, a file descriptor or any other primitive is already that.
 * - Bytes (`Buffer`, any `Uint8Array`, shared memory included) become a private
 *   copy, made from the array's own storage without running any of its code.
 * - Anything Node would read as a `file:` URL — a `URL`, or any object with an
 *   `href` — becomes the path string, converted here, once, by Node's own
 *   `fileURLToPath`. If that throws, the call fails with the error Node would
 *   have given a real URL of that shape; the object is never passed on.
 * - An array (`glob` takes a list of patterns) is settled element by element.
 * - Any other object carries no path (a `FileHandle`) and is left alone.
 */
export function settlePath(value: unknown): unknown {
  if (isArray(value)) {
    const list = settleList(value) as unknown[];
    for (let index = 0; index < list.length; index += 1) {
      const entry = list[index];
      list[index] = isArray(entry) ? entry : settlePath(entry);
    }
    return list;
  }
  if (!isObjectLike(value)) {
    return value;
  }
  if (isUint8Array(value)) {
    return new Bytes(value as Uint8Array);
  }
  if (carriesNoPath(value)) {
    return value;
  }
  return fileUrlToPath(value);
}

/** The text of a byte path, decoded the way Node decodes it. */
export function decodePath(bytes: Uint8Array): string {
  return reflectApply(utf8Decode, utf8, [bytes]) as string;
}
