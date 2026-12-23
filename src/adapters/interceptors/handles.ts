import { packageOwningPath } from '../../domain/package-dir.js';
import { withoutDisguisedFrames } from '../attribution/compiled-attributor.js';
import { runAsHandle } from '../attribution/handle-context.js';
import { StackAttributor } from '../attribution/stack-attributor.js';
import {
  behindHandle,
  captureNearStack,
  captureStack,
  isHandle,
  loadBuiltin,
  loadingForSelf,
  noteHandle,
  type AnyFn,
} from './support.js';

/**
 * A package's own copy of a built-in.
 *
 * Attribution reads the stack, and the stack names whoever is *running*. That
 * is the wrong party whenever a function is handed to someone else to call:
 *
 * ```js
 * // in a dependency with no rights at all
 * require('granted-package').on('tick', require('fs').rmSync);
 * ```
 *
 * When `rmSync` runs, the only frames on the stack are `granted-package`'s. So
 * a dependency that `require`s a built-in is given a copy of it — the same
 * functions, each wrapped to run as *that package's handle* (see
 * {@link import('../attribution/handle-context.js')}). Whoever ends up calling
 * it, the package it was handed to is part of the call, and is asked too.
 *
 * What makes this safe to add is that it only ever adds a party. A call that
 * reaches a built-in some other way — an ES `import`, a constructor, a method
 * of an object a built-in returned — carries no handle and is attributed from
 * the stack, exactly as before.
 *
 * The owner of a handle is read from the stack *at the `require`*, not from the
 * module doing the requiring: `require.cache[other].require('fs')` runs another
 * module's `require`, and would otherwise be handed that module's copy.
 *
 * An ES `import` has no stack to read — and needs none: the loader itself says
 * which module is importing. Where the runtime has synchronous loader hooks
 * that can be used safely (Node 24 and later, Deno), a dependency's
 * `import … from 'node:fs'` resolves to a module made for that one package.
 * Without them — Node 20 and 22, Bun — an `import` is handed the real
 * built-in, and a call made with it is attributed from the stack alone.
 */

/** The built-ins a capability can be reached through. */
const CAPABLE: ReadonlySet<string> = new Set([
  'fs',
  'fs/promises',
  'child_process',
  'net',
  'tls',
  'http',
  'https',
  'http2',
  'dgram',
  'dns',
  'dns/promises',
  'vm',
]);

/** Members that are themselves a module's worth of functions. */
const NESTED: ReadonlySet<PropertyKey> = new Set<PropertyKey>(['promises']);

/** The owner recorded for a handle nobody could be named for. */
export const UNATTRIBUTED_HANDLE = '(unattributed)';

/** The built-in `request` names, without its `node:` prefix; null if none of ours. */
export function capableBuiltin(request: unknown): string | null {
  if (typeof request !== 'string') {
    return null;
  }
  const name = request.startsWith('node:') ? request.slice('node:'.length) : request;
  return CAPABLE.has(name) ? name : null;
}

/** One package's copies: real value → that package's handle on it. */
const issued = new Map<string, WeakMap<object, object>>();

function copiesFor(owner: string): WeakMap<object, object> {
  let copies = issued.get(owner);
  if (copies === undefined) {
    copies = new WeakMap();
    issued.set(owner, copies);
  }
  return copies;
}

/**
 * Whether a member is a class. A class is handed over as it is: wrapped, it
 * would stop being the constructor its own instances point back at, and
 * `socket.constructor === net.Socket` is a thing real code checks.
 */
function isClassLike(key: PropertyKey, value: AnyFn): boolean {
  if (typeof key !== 'string' || key.length === 0) {
    return true; // a symbol-keyed function is not an API a package calls by name
  }
  const first = key.charCodeAt(0);
  return (first >= 65 && first <= 90) || /^class\s/.test(describe(value));
}

function describe(value: AnyFn): string {
  try {
    return Function.prototype.toString.call(value);
  } catch {
    return '';
  }
}

/**
 * Whether a proxy may answer a read of `key` with something other than what
 * the target holds: not for a property that can never change.
 */
function mustReadTrue(target: object, key: PropertyKey): boolean {
  const descriptor = Reflect.getOwnPropertyDescriptor(target, key);
  if (descriptor === undefined || descriptor.configurable === true) {
    return false;
  }
  return 'value' in descriptor
    ? descriptor.writable !== true
    : descriptor.get === undefined;
}

function handleOnFunction(owner: string, real: AnyFn): AnyFn {
  const copies = copiesFor(owner);
  const existing = copies.get(real);
  if (existing !== undefined) {
    return existing as AnyFn;
  }
  const handle: AnyFn = new Proxy(real, {
    apply(target, thisArg, args: unknown[]): unknown {
      return runAsHandle(owner, () => Reflect.apply(target, behindHandle(thisArg), args));
    },
    construct(target, args: unknown[], newTarget): object {
      return runAsHandle(
        owner,
        () =>
          Reflect.construct(
            target,
            args,
            newTarget === handle ? target : newTarget,
          ) as object,
      );
    },
  });
  copies.set(real, handle);
  noteHandle(handle, real);
  return handle;
}

/** What a read of `key` on a package's copy answers, given what the module holds. */
function copyOfMember(
  owner: string,
  target: object,
  key: PropertyKey,
  value: unknown,
): unknown {
  if (isHandle(value) || mustReadTrue(target, key)) {
    return value;
  }
  if (typeof value === 'function') {
    return isClassLike(key, value as AnyFn)
      ? value
      : handleOnFunction(owner, value as AnyFn);
  }
  if (typeof value === 'object' && value !== null && NESTED.has(key)) {
    return handleOnModule(owner, value);
  }
  return value;
}

/** `owner`'s copy of a built-in's exports. */
export function handleOnModule(owner: string, real: object): object {
  if (isHandle(real)) {
    return real;
  }
  const copies = copiesFor(owner);
  const existing = copies.get(real);
  if (existing !== undefined) {
    return existing;
  }
  const handle: object = new Proxy(real, {
    get(target, key, receiver): unknown {
      const value: unknown = Reflect.get(
        target,
        key,
        receiver === handle ? target : receiver,
      );
      return copyOfMember(owner, target, key, value);
    },
    getOwnPropertyDescriptor(target, key): PropertyDescriptor | undefined {
      const descriptor = Reflect.getOwnPropertyDescriptor(target, key);
      if (descriptor === undefined || !('value' in descriptor)) {
        return descriptor;
      }
      return { ...descriptor, value: copyOfMember(owner, target, key, descriptor.value) };
    },
    // A package that patches the module (`fs.readFile = wrapped`) patches the
    // real one, as it always did — and never with one package's handle, which
    // would then answer for everybody who calls it.
    set(target, key, value: unknown, receiver): boolean {
      return Reflect.set(
        target,
        key,
        behindHandle(value),
        receiver === handle ? target : receiver,
      );
    },
    defineProperty(target, key, descriptor): boolean {
      return Reflect.defineProperty(
        target,
        key,
        'value' in descriptor
          ? { ...descriptor, value: behindHandle(descriptor.value as unknown) }
          : descriptor,
      );
    },
  });
  copies.set(real, handle);
  noteHandle(handle, real);
  return handle;
}

/** The loader, as far as this file needs to know it. */
interface Loader {
  _load?: unknown;
  prototype?: { require?: unknown };
  registerHooks?: unknown;
}

/** The made-up scheme a dependency's `import` of a built-in resolves to. */
const HANDLE_SCHEME = 'dephawk-handle:';

/** Where a module made for one package redeems its copy. Useless without a ticket. */
const REDEEM = Symbol.for('dephawk.handle');

/** Copies waiting to be collected by the module that was made for them. */
const tickets = new Map<string, object>();

/**
 * Who is importing, from the URL the loader gives for the importing module.
 * Null: the user's own code. Anything that is not a file on disk — `data:`,
 * `blob:`, code made at runtime — is nobody's.
 */
function ownerOfModule(parentURL: unknown): string | null {
  if (typeof parentURL !== 'string') {
    return null; // the entry point
  }
  if (!parentURL.startsWith('file:')) {
    return UNATTRIBUTED_HANDLE;
  }
  try {
    return packageOwningPath(decodeURIComponent(new URL(parentURL).pathname));
  } catch {
    return UNATTRIBUTED_HANDLE;
  }
}

const IDENTIFIER = /^[A-Za-z_$][\w$]*$/;
const RESERVED: ReadonlySet<string> = new Set(
  (
    'arguments await break case catch class const continue debugger default delete do else ' +
    'enum eval export extends false finally for function if implements import in instanceof ' +
    'interface let new null package private protected public return static super switch this ' +
    'throw true try typeof var void while with yield'
  ).split(' '),
);

/** The source of the module one package's `import` of a built-in resolves to. */
function sourceFor(real: object, ticket: string): string {
  const names = Object.keys(real).filter(
    (name) => IDENTIFIER.test(name) && !RESERVED.has(name),
  );
  return [
    `const handle = globalThis[Symbol.for('dephawk.handle')](${JSON.stringify(ticket)});`,
    'export default handle;',
    names.length === 0 ? '' : `export const { ${names.join(', ')} } = handle;`,
  ].join('\n');
}

/**
 * Whether this runtime's synchronous loader hooks can be used without changing
 * how the program itself loads.
 *
 * Node 22 has `module.registerHooks`, and registering anything with it moves
 * every CommonJS file onto the ES loader's own `require` — one with no
 * `require.cache`, and which resolves a `require` as if it were an `import`.
 * A program that deletes from `require.cache` would break for being watched.
 * From Node 24 the hooks sit inside the CommonJS loader and change nothing.
 */
function loaderHooksAreSafe(): boolean {
  const versions = process.versions as { node?: string; bun?: string };
  if (typeof (globalThis as { Deno?: unknown }).Deno !== 'undefined') {
    return true;
  }
  if (typeof versions.bun === 'string') {
    return false;
  }
  return Number((versions.node ?? '0').split('.')[0]) >= 24;
}

function newTicket(): string {
  const crypto = loadBuiltin<{
    randomBytes(size: number): { toString(enc: string): string };
  }>('node:crypto');
  return crypto.randomBytes(16).toString('hex');
}

interface ResolveContext {
  readonly parentURL?: unknown;
  readonly conditions?: unknown;
}
type Next = (specifier: string, context: unknown) => unknown;

/**
 * Give a dependency's ES `import` of a built-in that dependency's own copy.
 * Returns whether the runtime could be asked to.
 */
function issueToImports(Module: Loader): boolean {
  const register = Module.registerHooks;
  if (typeof register !== 'function' || !loaderHooksAreSafe()) {
    return false;
  }
  const host = globalThis as unknown as Record<symbol, unknown>;
  try {
    Object.defineProperty(host, REDEEM, {
      configurable: false,
      enumerable: false,
      writable: false,
      value: (ticket: unknown): object | undefined => {
        if (typeof ticket !== 'string') {
          return undefined;
        }
        const copy = tickets.get(ticket);
        tickets.delete(ticket); // once: whoever reads the source later holds nothing
        return copy;
      },
    });
    (register as AnyFn).call(Module, {
      resolve(specifier: string, context: ResolveContext, next: Next): unknown {
        if (typeof specifier === 'string' && specifier.startsWith(HANDLE_SCHEME)) {
          // Only this hook makes these. Asked for by name, it is somebody
          // reaching for another package's copy.
          throw new Error(`Cannot find module '${specifier}'`);
        }
        const name = active ? capableBuiltin(specifier) : null;
        // A plain `require` is answered where it is made (see `issueHandles`),
        // from the stack. What is left is everything the ES loader resolves.
        const conditions = context.conditions;
        if (
          name === null ||
          !Array.isArray(conditions) ||
          !conditions.includes('import')
        ) {
          return next(specifier, context);
        }
        const owner = ownerOfModule(context.parentURL);
        if (owner === null) {
          return next(specifier, context);
        }
        return {
          url: `${HANDLE_SCHEME}${name}?${encodeURIComponent(owner)}`,
          format: 'module',
          shortCircuit: true,
        };
      },
      load(url: string, context: unknown, next: Next): unknown {
        if (typeof url !== 'string' || !url.startsWith(HANDLE_SCHEME)) {
          return next(url, context);
        }
        const [name = '', owner = ''] = url.slice(HANDLE_SCHEME.length).split('?');
        const real = loadBuiltin<object>(`node:${name}`);
        const ticket = newTicket();
        tickets.set(ticket, handleOnModule(decodeURIComponent(owner), real));
        return {
          format: 'module',
          shortCircuit: true,
          source: sourceFor(real, ticket),
        };
      },
    });
    return true;
  } catch {
    return false;
  }
}

/** Loaders already issuing handles; the wrap is permanent, the switch is not. */
const issuing = new WeakSet<object>();
let active = false;
const frames = new StackAttributor();

/** Enough to see past dephawk's own frames and the loader's to the caller. */
const NEAR_FRAMES = 8;

/**
 * Who is asking for a built-in: the module whose code called `require`. Null
 * is the user's own code, which is handed the real module.
 *
 * The nearest frame, not the usual attribution — a package that asks for `fs`
 * is given its own copy even while it is being called by another. Read from a
 * few frames first, because this runs on every `require` of a built-in; the
 * whole stack only when those few name nobody.
 */
function ownerAtAcquisition(): string | null {
  let owner = frames.nearest(withoutDisguisedFrames(captureNearStack(NEAR_FRAMES)));
  if (owner === undefined) {
    owner = frames.nearest(withoutDisguisedFrames(captureStack()));
  }
  return owner === undefined ? UNATTRIBUTED_HANDLE : owner;
}

function issue(request: unknown, loaded: unknown): unknown {
  if (
    !active ||
    loadingForSelf() ||
    capableBuiltin(request) === null ||
    typeof loaded !== 'object' ||
    loaded === null ||
    isHandle(loaded)
  ) {
    return loaded;
  }
  let owner: string | null;
  try {
    owner = ownerAtAcquisition();
  } catch {
    return loaded;
  }
  return owner === null ? loaded : handleOnModule(owner, loaded);
}

/**
 * Make `require` — and the two other ways CommonJS reaches a built-in — hand a
 * dependency its own copy. Wraps once; {@link setHandlesActive} is the switch.
 */
export function issueHandles(Module: Loader): void {
  if (issuing.has(Module)) {
    return;
  }
  issuing.add(Module);

  // `require(x)` calls `Module._load(x, this)` on Node, and on Bun does not: so
  // both are wrapped, and the one `require` is about to make is left to it.
  let throughRequire: unknown;
  let pending = false;

  const load = Module._load;
  if (typeof load === 'function') {
    try {
      Module._load = function _load(this: unknown, ...args: unknown[]): unknown {
        const mine = !(pending && args[0] === throughRequire);
        pending = false;
        const loaded: unknown = Reflect.apply(load as AnyFn, this, args);
        return mine ? issue(args[0], loaded) : loaded;
      };
    } catch {
      /* frozen — `require` below still issues */
    }
  }

  const proto = Module.prototype;
  const required = proto?.require;
  if (proto !== undefined && typeof required === 'function') {
    try {
      proto.require = function require(this: unknown, ...args: unknown[]): unknown {
        throughRequire = args[0];
        pending = true;
        let loaded: unknown;
        try {
          loaded = Reflect.apply(required as AnyFn, this, args);
        } finally {
          pending = false;
        }
        return issue(args[0], loaded);
      };
    } catch {
      /* frozen */
    }
  }

  issueToImports(Module);

  const host = process as unknown as { getBuiltinModule?: unknown };
  const getBuiltin = host.getBuiltinModule;
  if (typeof getBuiltin === 'function') {
    try {
      host.getBuiltinModule = function getBuiltinModule(
        this: unknown,
        ...args: unknown[]
      ): unknown {
        return issue(args[0], Reflect.apply(getBuiltin as AnyFn, this, args));
      };
    } catch {
      /* frozen */
    }
  }
}

/** Turn handle issuing on or off. */
export function setHandlesActive(on: boolean): void {
  active = on;
}
