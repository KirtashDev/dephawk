import { basename, dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isPersistenceTarget, isSensitivePath } from '../../domain/sensitivity.js';
import {
  isOutsideProject,
  isPersistenceWrite,
  projectRootOf,
  isWipeTarget,
} from '../../domain/threat.js';
import {
  isDephawkConfigPath,
  protectedPathAffectedBy,
} from '../../domain/protected-path.js';
import { packageOwningPath } from '../../domain/package-dir.js';
import type { Capability } from '../../domain/capability.js';
import type {
  CapabilityInterceptor,
  Decision,
  Disposable,
  InterceptedCall,
} from '../../application/ports.js';
import {
  contextRestorer,
  deleting,
  runDeleting,
  runDeletingLater,
  runScheduled,
  runWithCauses,
} from '../attribution/scheduling-context.js';
import {
  blockedError,
  captureStack,
  loadBuiltin,
  noteSurface,
  patchMethod,
  report,
  restorer,
  type AnyFn,
  type RecordFn,
} from './support.js';
import { decodePath, settleBag, settlePath } from './settle.js';
import { noteSecretFile } from './taint.js';

const fs = loadBuiltin('node:fs') as Record<string, unknown> & {
  realpathSync?: ((p: string) => string) & { native?: (p: string) => string };
  promises?: Record<string, unknown>;
};

const homeDirectory = (loadBuiltin('node:os') as { homedir(): string }).homedir;

/** Node's own path-type check: true for a Buffer *and* any plain Uint8Array. */
const isUint8Array = (
  loadBuiltin('node:util') as { types: { isUint8Array(value: unknown): boolean } }
).types.isUint8Array;

/** One path argument of an `fs` member, and what touching it amounts to. */
interface PathArgument {
  readonly index: number;
  readonly capability: Capability;
}

/** An `fs` member to patch, and which of its arguments name paths. */
interface FsMethod {
  readonly key: string;
  readonly paths: readonly PathArgument[];
  /**
   * The argument index carrying open flags, if this is an `open`-family member.
   * When set, the path at index 0 is judged by the *flags* — a read when the
   * file is opened for reading, a write when opened for writing — instead of the
   * static {@link paths} list. Without this, `open(path, 'w')` was classed as a
   * read, so a write to a persistence/sensitive path through the returned
   * descriptor (`fs.writeSync(fd, …)`, which is fd-based and unpatched) slipped
   * past every write-side rule.
   */
  readonly flagsIndex?: number;
  /**
   * A member that copies/moves a whole directory tree (`cp`/`rename`). Its leaves
   * are created by Node's internal copy, invisible to every per-member patch, so
   * when the source is a directory the wrapper enumerates them and judges each
   * destination leaf as an `fs.write`.
   */
  readonly treeCopy?: boolean;
  /**
   * For a member that with `recursive: true` hands a whole tree to the
   * runtime's own walk — which, in Node, calls back into `fs` an entry at a
   * time: where its options are, and whether the tree is being deleted. See
   * {@link FsInterceptor.walk}.
   */
  readonly walk?: { readonly options: number; readonly deletes: boolean };
  /**
   * A member that removes one entry and does nothing else: what the runtime's
   * walk calls, an entry at a time, to delete a tree. See
   * {@link FsInterceptor.walk}.
   */
  readonly removesEntry?: boolean;
  /**
   * Where this member says what permissions the file ends up with, if it does:
   * the way an execute bit gets onto a file. See {@link ModeSource}.
   */
  readonly mode?: ModeSource;
}

/**
 * How a member can leave an executable file behind.
 *
 * - `set`: the mode is the argument at `index`, applied to a file that exists
 *   (`chmod`).
 * - `create`: the mode is the argument at `index`, used only if the call
 *   creates the file (`open(path, 'w', 0o755)`).
 * - `options`: the same, as the `mode` property of the options object at
 *   `index` (`writeFile`, `createWriteStream`).
 * - `source`: the destination takes the permissions of the source
 *   (`copyFile`, `rename`, `link`, `cp`).
 * - `descriptor`: as `set`, on an open file instead of a path (`fchmod`).
 */
type ModeSource =
  | { readonly kind: 'set'; readonly index: number }
  | { readonly kind: 'descriptor'; readonly index: number }
  | { readonly kind: 'create'; readonly index: number }
  | { readonly kind: 'options'; readonly index: number }
  | { readonly kind: 'source' };

/** Owner, group or other: any of them makes the file something to run. */
const EXECUTE_BITS = 0o111;

/**
 * The execute bits of a mode argument, read the way Node reads one: an integer,
 * or a string of octal digits. Anything else Node refuses, so it grants nothing.
 */
function executeBits(mode: unknown): number {
  if (typeof mode === 'number') {
    return Number.isInteger(mode) ? mode & EXECUTE_BITS : 0;
  }
  if (typeof mode === 'string' && /^[0-7]+$/.test(mode)) {
    return Number.parseInt(mode, 8) & EXECUTE_BITS;
  }
  return 0;
}

const reads = (key: string): FsMethod => ({
  key,
  paths: [{ index: 0, capability: 'fs.read' }],
});

const writes = (key: string): FsMethod => ({
  key,
  paths: [{ index: 0, capability: 'fs.write' }],
});

/** `rm(path, options)`: a write that, with `recursive`, takes a whole tree. */
const deletes = (key: string): FsMethod => ({
  ...writes(key),
  walk: { options: 1, deletes: true },
  removesEntry: true,
});

/** A write whose options (at `index`) can carry the mode of a new file. */
const creates = (key: string, index: number): FsMethod => ({
  ...writes(key),
  mode: { kind: 'options', index },
});

/** `chmod(path, mode)`: a write that sets the permissions outright. */
const setsMode = (key: string): FsMethod => ({
  ...writes(key),
  mode: { kind: 'set', index: 1 },
});

/** `open`/`openSync`/`promises.open` — path at index 0, flags at index 1. */
const opens = (key: string): FsMethod => ({
  key,
  paths: [{ index: 0, capability: 'fs.read' }],
  flagsIndex: 1,
  mode: { kind: 'create', index: 2 },
});

/**
 * Whether an open-flags argument requests read / write access. Handles both the
 * string forms (`'r'`, `'w'`, `'a'`, `'r+'`, `'as'`, …) and the numeric bitmask
 * (`O_RDONLY`/`O_WRONLY`/`O_RDWR` in the low two bits). A missing/unknown flag
 * defaults to `'r'` — read-only — which is Node's own default.
 */
function accessMode(flags: unknown): { read: boolean; write: boolean } {
  if (typeof flags === 'number') {
    const access = flags & 0o3; // O_ACCMODE
    return {
      read: access === 0 /* O_RDONLY */ || access === 2 /* O_RDWR */,
      write: access === 1 /* O_WRONLY */ || access === 2 /* O_RDWR */,
    };
  }
  if (typeof flags === 'string') {
    return { read: /[r+]/.test(flags), write: /[wa+]/.test(flags) };
  }
  return { read: true, write: false };
}

/**
 * The two members that make a file stream. Named, because the classes behind
 * them (`fs.ReadStream`, `fs.WriteStream`) are judged as the same call: see
 * {@link FsInterceptor.patchStreams}.
 */
const READ_STREAM = reads('createReadStream');
const WRITE_STREAM = creates('createWriteStream', 1);

/** A stream opening its file: `open(path, flags, mode)`, from its own fields. */
const STREAM_OPEN = opens('open');

/** The stream classes on `fs`, each with its older alias and the call it stands for. */
const STREAM_CLASSES: readonly {
  readonly key: string;
  readonly alias: string;
  readonly method: FsMethod;
}[] = [
  { key: 'ReadStream', alias: 'FileReadStream', method: READ_STREAM },
  { key: 'WriteStream', alias: 'FileWriteStream', method: WRITE_STREAM },
];

/** `fs` members taking a single path. */
const SINGLE_PATH: readonly FsMethod[] = [
  reads('readFile'),
  reads('readFileSync'),
  READ_STREAM,
  opens('open'),
  opens('openSync'),
  // `openAsBlob('~/.ssh/id_rsa')` hands back a Blob whose `.text()`/`.stream()`
  // reads the file without ever calling a named read member — a quiet way in.
  reads('openAsBlob'),
  // Listing is reading: `readdir('~/.ssh')` names every key on the machine and
  // every host in `known_hosts` without opening one of them, which is exactly
  // the reconnaissance step that precedes the theft.
  reads('readdir'),
  reads('readdirSync'),
  reads('opendir'),
  reads('opendirSync'),
  // Same shape, one level down: a symlink's target is content. `~/.ssh/id_rsa`
  // often points at the real key elsewhere, and following it by hand is how you
  // read the key without ever naming its path.
  reads('readlink'),
  reads('readlinkSync'),
  // `glob('~/.ssh/*')` is `readdir` with a filter — same recon, newer API.
  reads('glob'),
  reads('globSync'),
  // Watching is reading over time: `watch('~/.aws')` reports every change to a
  // secret directory — a recon/exfil channel that never calls a read member.
  reads('watch'),
  reads('watchFile'),
  creates('writeFile', 2),
  creates('writeFileSync', 2),
  creates('appendFile', 2),
  creates('appendFileSync', 2),
  WRITE_STREAM,
  // Destruction is a write: erasing a file changes it as surely as rewriting it,
  // and these are the members an attacker reaches for to remove evidence.
  { ...writes('unlink'), removesEntry: true },
  { ...writes('unlinkSync'), removesEntry: true },
  deletes('rm'),
  deletes('rmSync'),
  deletes('rmdir'),
  deletes('rmdirSync'),
  writes('truncate'),
  writes('truncateSync'),
  // Changing a file's mode, owner, or timestamps is a write to it: loosening the
  // permissions on `~/.ssh/id_rsa` (a read-enabler with no read of its own),
  // marking a dropped payload executable, or back-dating a tampered file to hide
  // it. The `f`-variants take a descriptor, not a path, so they are out of scope
  // like the rest of the fd-based surface.
  setsMode('chmod'),
  setsMode('chmodSync'),
  setsMode('lchmod'),
  setsMode('lchmodSync'),
  // A descriptor, not a path — and one line away from `chmod`: open the file,
  // then `fchmod(fd, 0o755)`. Nothing else about a descriptor is judged here,
  // but this is, with the path the descriptor was opened by.
  { key: 'fchmod', paths: [], mode: { kind: 'descriptor', index: 1 } },
  { key: 'fchmodSync', paths: [], mode: { kind: 'descriptor', index: 1 } },
  writes('chown'),
  writes('chownSync'),
  writes('lchown'),
  writes('lchownSync'),
  writes('utimes'),
  writes('utimesSync'),
  writes('lutimes'),
  writes('lutimesSync'),
];

/** `fs` members taking a source and a destination. */
const TWO_PATHS: readonly FsMethod[] = [
  // Renaming removes the original and creates the target: both are writes.
  {
    key: 'rename',
    mode: { kind: 'source' },
    treeCopy: true,
    paths: [
      { index: 0, capability: 'fs.write' },
      { index: 1, capability: 'fs.write' },
    ],
  },
  {
    key: 'renameSync',
    mode: { kind: 'source' },
    treeCopy: true,
    paths: [
      { index: 0, capability: 'fs.write' },
      { index: 1, capability: 'fs.write' },
    ],
  },
  // Copying reads the source and writes the destination.
  {
    key: 'copyFile',
    mode: { kind: 'source' },
    paths: [
      { index: 0, capability: 'fs.read' },
      { index: 1, capability: 'fs.write' },
    ],
  },
  {
    key: 'copyFileSync',
    mode: { kind: 'source' },
    paths: [
      { index: 0, capability: 'fs.read' },
      { index: 1, capability: 'fs.write' },
    ],
  },
  // `cp` is `copyFile`'s recursive successor, and the difference matters: one
  // call — `cp('~/.ssh', '/tmp/loot', { recursive: true })` — takes the entire
  // directory. It does not route through `copyFile`, so patching that one was
  // not enough.
  {
    key: 'cp',
    mode: { kind: 'source' },
    treeCopy: true,
    walk: { options: 2, deletes: false },
    paths: [
      { index: 0, capability: 'fs.read' },
      { index: 1, capability: 'fs.write' },
    ],
  },
  {
    key: 'cpSync',
    mode: { kind: 'source' },
    treeCopy: true,
    walk: { options: 2, deletes: false },
    paths: [
      { index: 0, capability: 'fs.read' },
      { index: 1, capability: 'fs.write' },
    ],
  },
  // A hard link is a second name for the *same bytes*. `link('~/.ssh/id_rsa',
  // 'notes.txt')` then `readFileSync('notes.txt')` reads the key — and unlike a
  // symlink, the read-time `realpath` resolution cannot catch it: a hard link is
  // a co-equal directory entry, so `realpath('notes.txt')` is `notes.txt`, not
  // the key. The only place to see it is the moment the alias is made. The alias
  // is a full read/write handle to the source's inode, so the source counts as
  // *both* a read (leaking `~/.ssh/id_rsa`) and a write — the write matters for
  // the protected audit log: `link(sink, alias)` then `writeFileSync(alias)`
  // would otherwise truncate the log through a name the tamper check never sees.
  // The destination is a write too (the into-package takeover check applies).
  {
    key: 'link',
    mode: { kind: 'source' },
    paths: [
      { index: 0, capability: 'fs.read' },
      { index: 0, capability: 'fs.write' },
      { index: 1, capability: 'fs.write' },
    ],
  },
  {
    key: 'linkSync',
    mode: { kind: 'source' },
    paths: [
      { index: 0, capability: 'fs.read' },
      { index: 0, capability: 'fs.write' },
      { index: 1, capability: 'fs.write' },
    ],
  },
  // A symlink writes only its destination — planting one at a sensitive path
  // (`symlink('/tmp/attacker-key', '~/.ssh/authorized_keys')`, or a payload
  // inside another package) is a write with no read member behind it. Only the
  // destination (index 1) counts: the target (index 0) is a path the link merely
  // points at, not read here — reading *through* the link later is caught by the
  // read-time realpath resolution, and treating the target as a read would flag
  // the many legitimate symlinks a build creates into its own tree.
  {
    key: 'symlink',
    paths: [{ index: 1, capability: 'fs.write' }],
  },
  {
    key: 'symlinkSync',
    paths: [{ index: 1, capability: 'fs.write' }],
  },
];

const METHODS: readonly FsMethod[] = [...SINGLE_PATH, ...TWO_PATHS];

/** The subset `fs.promises` exposes, under the same names. */
const PROMISE_METHODS: readonly FsMethod[] = METHODS.filter(
  (method) =>
    !method.key.endsWith('Sync') &&
    !method.key.startsWith('create') &&
    // There it is `FileHandle.chmod`, patched when the first handle is seen.
    method.key !== 'fchmod',
);

export interface FsInterceptorOptions {
  /**
   * Paths belonging to dephawk itself, refused to everyone. See
   * {@link import('../../domain/protected-path.js')}. Passed here as well as to
   * the policy engine because the interceptor needs to know which mundane paths
   * are worth reporting at all.
   */
  readonly protectedPaths?: readonly string[];
  /**
   * The directory inside which making a file executable is nobody's business:
   * the project. Defaults to the directory the process was started in; null
   * exempts nothing. See {@link isOutsideProject}.
   */
  readonly projectRoot?: string | null;
}

/**
 * Intercepts filesystem access to *sensitive* paths (`~/.ssh`, `~/.aws`,
 * `.npmrc`, `.env`, `/etc/passwd`, …) and to dephawk's own protected paths.
 * Mundane paths pass through untouched with no stack capture, so the common
 * case (reading app/`node_modules` files) is not slowed. Covers the callback,
 * sync, stream, and `fs.promises` surfaces, including the reconnaissance members
 * (`readdir`, `opendir`, `readlink`, `glob`, `watch` — learning what a secret
 * directory holds, where a key really lives, or when it changes), the bulk ones (`cp` takes a whole tree in
 * one call) and the destructive ones (`unlink`, `rm`, `truncate`, `rename`) an
 * attacker uses to remove traces.
 *
 * A file stream and a recursive `rm` or `cp` are finished by the runtime after
 * the call returns, through these same members and with nobody on the stack;
 * they are judged as the act of whoever asked (ADR 0025).
 *
 * Limitation: file-descriptor-based calls (`read(fd, …)`), `realpath` (called
 * constantly by module resolution, so it would report far more than it caught),
 * and native addons are not covered. ESM named imports
 * (`import { readFileSync } from 'node:fs'`) *are* — see {@link loadBuiltin} for
 * why the interceptor acquires `fs` through `require`.
 */
export class FsInterceptor implements CapabilityInterceptor {
  readonly name = 'fs';
  private readonly protectedPaths: readonly string[];
  private readonly projectRoot: string | null;
  private record: RecordFn | null = null;
  private fileHandlePatched = false;
  /** Streams whose making was reported, until they open. See {@link StreamAct}. */
  private readonly madeStreams = new WeakMap<object, StreamAct>();
  /** The stream being made or opened right now, if one is. Synchronous. */
  private act: StreamAct | null = null;
  /** The stream whose own constructor is running under a `create…Stream` call. */
  private making: StreamAct | null = null;

  constructor(options: FsInterceptorOptions = {}) {
    this.protectedPaths = options.protectedPaths ?? [];
    this.projectRoot =
      options.projectRoot === undefined ? startDirectory() : options.projectRoot;
  }

  install(record: RecordFn): Disposable {
    const restores: (() => void)[] = [];
    this.record = record;
    // Everything below records through this, so that a stream's one act is
    // reported once: see {@link recordOnce}.
    const once: RecordFn = (call) => this.recordOnce(record, call);

    this.patchAll(fs as unknown as Record<string, unknown>, METHODS, once, restores);

    const promises = (fs as unknown as { promises?: Record<string, unknown> }).promises;
    if (promises !== undefined) {
      this.patchAll(promises, PROMISE_METHODS, once, restores);
    }

    this.patchStreams(once, restores);

    return restorer(restores);
  }

  private patchAll(
    target: Record<string, unknown>,
    methods: readonly FsMethod[],
    record: RecordFn,
    restores: (() => void)[],
  ): void {
    for (const method of methods) {
      const makesStream = method === READ_STREAM || method === WRITE_STREAM;
      const restore = patchMethod(
        target,
        method.key,
        (original) =>
          (...args: unknown[]): unknown => {
            if (makesStream) {
              return this.makeStream(record, method, args, () => original(...args));
            }
            if (method.removesEntry === true && isBeingDeleted(args)) {
              // The runtime removing an entry of a directory that is being
              // deleted whole: judged when the delete was called.
              return original(...args);
            }
            this.judge(record, method, args);
            if (method.walk !== undefined && isRecursive(args[method.walk.options])) {
              return this.walk(method, args, () => original(...args));
            }
            if (method.flagsIndex !== undefined && EXECUTE_BITS_MEAN_SOMETHING) {
              // Remember which path the descriptor is for: `fchmod` will ask.
              return this.openAndRemember(original, args, restores);
            }
            return original(...args);
          },
      );
      if (restore) {
        restores.push(restore);
      }
    }
  }

  /**
   * Everything a call to `method` is judged on, before it is made: its paths,
   * and the permissions it leaves behind. Throws when the call is refused.
   */
  private judge(record: RecordFn, method: FsMethod, args: unknown[]): void {
    forgetResolvedPath();
    // Judge the paths Node will open, not the ones the caller's object
    // answers with this time: see {@link settlePath}.
    settlePathArguments(method, args);
    if (method.flagsIndex !== undefined) {
      // `open`-family: judge the path by the flags, not a fixed role. A
      // write-intent open runs the full write-side gate (persistence,
      // into-package, sensitive write); a read-intent open runs the read
      // gate. `r+`/`w+`/`a+` are both, so both fire.
      const mode = accessMode(args[method.flagsIndex]);
      for (const path of resolvePaths(args[0])) {
        if (mode.read) {
          this.checkPath(record, 'fs.read', path);
        }
        if (mode.write) {
          this.checkPath(record, 'fs.write', path);
        }
      }
    } else {
      for (const { index, capability } of method.paths) {
        for (const path of resolvePaths(args[index])) {
          this.checkPath(record, capability, path);
        }
      }
    }
    if (method.mode !== undefined && EXECUTE_BITS_MEAN_SOMETHING) {
      this.checkExecutable(record, method, method.mode, args);
    }
    if (method.treeCopy) {
      this.checkTreeCopy(record, method, args);
    }
  }

  /**
   * Record a call, unless it is the stream now being made or opened saying
   * again what it has already been allowed.
   *
   * A file stream is one act in two moments: it is made by a call that names
   * a path, and it opens that path a tick later, from inside the runtime. Both
   * moments are judged — the second because the path, the flags and the mode
   * are fields anyone holding the stream can change in between — but an act
   * that was allowed when the stream was made is not a second act when the
   * stream opens. Reported twice, the second report named nobody, and under
   * `enforce` a package granted the file was refused it. See ADR 0025.
   */
  private recordOnce(record: RecordFn, call: InterceptedCall): Decision {
    const act = this.act;
    if (act === null) {
      return record(call);
    }
    const key = `${call.capability}\0${call.detail}`;
    if (act.allowed.has(key)) {
      return ALLOWED;
    }
    const decision = record(call);
    if (decision.allow) {
      act.allowed.add(key);
      act.stack ??= call.rawStack;
    }
    return decision;
  }

  /**
   * Make a call that takes a whole tree, already judged, as one act.
   *
   * Node's `rm` and `cp` do the tree themselves, in JavaScript, through the
   * same `fs` members a package calls — so each entry arrives here as a call
   * of its own. In the synchronous forms the caller is still on the stack. In
   * the others it is not: the entries are touched from I/O callbacks, and were
   * reported as nobody's; under `enforce` they were refused as nobody's, from
   * inside the runtime, where a refusal is an uncaught exception and the
   * process ends. Puppeteer deleting its own temporary browser profile was
   * enough.
   *
   * So the walk is run as what it is: the caller's. What it does later is
   * explained by the caller's stack. And while a *delete* runs, removing an
   * entry inside the directory it was asked to delete is that delete, not
   * another — which is all `rmSync` in native code, Bun and Deno ever showed.
   * Only removing is: anything else done inside that directory meanwhile, a
   * write or a link, is judged as it always was. A copy gets no such
   * treatment at all: it takes a `filter`, the caller's own code run on every
   * entry, and what that does is the caller doing it.
   */
  private walk(method: FsMethod, args: unknown[], call: () => unknown): unknown {
    const removes = method.walk?.deletes === true;
    const later = !method.key.endsWith('Sync');
    if (!removes && !later) {
      return call(); // a synchronous copy: the caller is on the stack throughout
    }
    const roots = removes ? treeRoot(args[0]) : [];
    if (!later) {
      return runDeleting(roots, call);
    }
    const stack = captureStack();
    const last = args.length - 1;
    const callback = args[last];
    if (typeof callback === 'function') {
      // The caller's callback is the caller's again, not part of the walk.
      const asBefore = contextRestorer();
      args[last] = function (this: unknown, ...results: unknown[]): unknown {
        return asBefore(() => Reflect.apply(callback, this, results) as unknown);
      };
    }
    return removes ? runDeletingLater(stack, roots, call) : runScheduled(stack, call);
  }

  /**
   * Judge a call that makes a file stream, make it, and keep what was learnt
   * for when it opens.
   *
   * `receiver` is the object the class was applied to, for the callers that
   * build a stream the old way (`ReadStream.apply(this, arguments)`,
   * graceful-fs): there the stream is `this`, not what the call returns.
   */
  private makeStream(
    record: RecordFn,
    method: FsMethod,
    args: unknown[],
    make: () => unknown,
    receiver?: unknown,
  ): unknown {
    // On Bun `createReadStream` builds the stream through `fs.ReadStream`, so
    // one call arrives here twice. The second is the first, not another.
    const act: StreamAct = this.making ?? {
      allowed: new Set<string>(),
      stack: undefined,
    };
    const outerAct = this.act;
    const outerMaking = this.making;
    let made: unknown;
    try {
      this.act = act;
      this.judge(record, method, args);
      this.act = outerAct;
      this.making = act;
      made = make();
    } finally {
      this.act = outerAct;
      this.making = outerMaking;
    }
    const stream = isObjectLike(made) ? made : receiver;
    // Only a stream somebody was told about is worth remembering: a mundane
    // one had no stack captured, and has nothing to say when it opens.
    if (act.stack !== undefined && isObjectLike(stream)) {
      this.madeStreams.set(stream, act);
    }
    return made;
  }

  /**
   * The stream classes themselves, and the moment a stream opens.
   *
   * `new fs.ReadStream(path)` is `fs.createReadStream(path)` without the
   * function: judged the same, with the caller still on the stack. Each class
   * is replaced by a proxy rather than a subclass so that everything else about
   * it holds — `instanceof`, calling it without `new`, extending it, and
   * applying it to an object of one's own.
   *
   * `_construct` is where a stream opens its file, on Node, Bun and Deno
   * alike, and it is looked up on the stream each time. What runs under it is
   * the stream's act: explained by whoever made the stream, and not reported
   * a second time.
   */
  private patchStreams(record: RecordFn, restores: (() => void)[]): void {
    const target = fs as unknown as Record<string, unknown>;
    // The interceptor, for the two functions below that must take the `this`
    // they are called with: a stream, or whatever the class is applied to.
    const watch = {
      make: (
        method: FsMethod,
        args: unknown[],
        build: () => unknown,
        receiver?: unknown,
      ): unknown => this.makeStream(record, method, args, build, receiver),
      open: (stream: unknown, open: () => unknown): unknown =>
        this.openStream(record, stream, open),
    };
    for (const { key, alias, method } of STREAM_CLASSES) {
      const Original = target[key];
      if (typeof Original !== 'function') {
        continue;
      }
      const prototype = (Original as { prototype?: unknown }).prototype;
      if (isObjectLike(prototype)) {
        const restore = patchMethod(
          prototype as Record<string, AnyFn>,
          '_construct',
          (original) =>
            function (this: unknown, ...args: unknown[]): unknown {
              return watch.open(this, () => Reflect.apply(original, this, args));
            },
        );
        if (restore) {
          restores.push(restore);
        }
      }
      const Watched: unknown = new Proxy(Original, {
        construct(made, args: unknown[], newTarget): object {
          return watch.make(method, args, () =>
            Reflect.construct(made, args, newTarget),
          ) as object;
        },
        apply(made, receiver, args: unknown[]): unknown {
          return watch.make(
            method,
            args,
            () => Reflect.apply(made, receiver, args),
            receiver,
          );
        },
      });
      for (const name of [key, alias]) {
        const descriptor = Object.getOwnPropertyDescriptor(target, name);
        if (descriptor === undefined || target[name] !== Original) {
          continue;
        }
        try {
          Object.defineProperty(target, name, {
            value: Watched,
            writable: true,
            configurable: true,
            enumerable: descriptor.enumerable === true,
          });
        } catch {
          continue;
        }
        restores.push(noteSurface(`fs.${name}`, () => target[name] === Watched));
        restores.push(() => {
          Object.defineProperty(target, name, descriptor);
        });
      }
      // `stream.constructor` is the class too, and would hand back the one
      // that judges nothing.
      if (isObjectLike(prototype)) {
        const owner = prototype as { constructor?: unknown };
        if (owner.constructor === Original) {
          try {
            owner.constructor = Watched;
            restores.push(() => {
              owner.constructor = Original;
            });
          } catch {
            /* a frozen prototype keeps its constructor; the open is still judged */
          }
        }
      }
    }
  }

  /**
   * Run a stream's own open as the act of whoever made the stream.
   *
   * On Node and Bun the open goes through `fs.open`, which judges it like any
   * other; all this adds is who to ask about it and what not to ask again. On
   * Deno the stream opens its file without `fs.open`, so the fields it is
   * about to open are judged here.
   */
  private openStream(record: RecordFn, stream: unknown, open: () => unknown): unknown {
    const made = isObjectLike(stream) ? this.madeStreams.get(stream) : undefined;
    if (made === undefined && !OPENS_BEHIND_FS) {
      // Nobody is known to have made it, and `fs.open` is about to be asked.
      return open();
    }
    if (made !== undefined) {
      this.madeStreams.delete(stream as object);
    }
    const act: StreamAct = made ?? { allowed: new Set<string>(), stack: undefined };
    const outer = this.act;
    this.act = act;
    try {
      const run = (): unknown => {
        if (OPENS_BEHIND_FS) {
          this.judgeOpening(record, stream);
        }
        return open();
      };
      return act.stack === undefined ? run() : runWithCauses([act.stack], run);
    } finally {
      this.act = outer;
    }
  }

  /** Judge the file a stream is about to open, from the fields it opens it by. */
  private judgeOpening(record: RecordFn, stream: unknown): void {
    if (!isObjectLike(stream)) {
      return;
    }
    const fields = stream as {
      fd?: unknown;
      path?: unknown;
      flags?: unknown;
      mode?: unknown;
    };
    if (typeof fields.fd === 'number') {
      return; // handed a file that is already open: nothing is opened here
    }
    this.judge(record, STREAM_OPEN, [fields.path, fields.flags, fields.mode]);
  }

  /**
   * Report a path worth reporting, and throw when the call is refused. Public so
   * another surface that reaches the filesystem by path — Bun's `Bun.file` /
   * `Bun.write` — is judged by exactly the same rules, symlinks included.
   */
  checkPath(record: RecordFn, capability: Capability, path: string): void {
    // Called from other surfaces too (Bun's own file API), with no wrapper
    // above to have done this: an answer from an earlier call is never reused.
    forgetResolvedPath();
    const isProtected = protectedPathAffectedBy(path, this.protectedPaths) !== null;
    // A write into an installed package's directory is reported whatever the
    // path looks like: only the policy engine knows who is writing, and one
    // package writing into another's is a takeover of that package's identity.
    // See {@link import('../../domain/package-dir.js')}.
    const intoPackage = capability === 'fs.write' && packageOwningPath(path) !== null;
    // Writing a shell startup file, a CI workflow (`.github/workflows/*.yml` —
    // the Shai-Hulud worm's self-persistence move), an editor auto-run hook or an
    // OS service unit is a write-side attack: judged on writes only, lexically.
    // See {@link import('../../domain/threat.js').isPersistenceWrite}.
    const persistence =
      capability === 'fs.write' &&
      (isPersistenceTarget(path) || isPersistenceWrite(path));
    // Planting dephawk's own config for the next run to load as policy is a
    // self-defense attack, matched by basename (its absolute path is unknown on a
    // no-config run). See {@link import('../../domain/protected-path.js')}.
    const configTamper = capability === 'fs.write' && isDephawkConfigPath(path);
    // Deleting (or chmod-ing, or renaming away) a whole home directory or the
    // root: the token-revocation wiper's `rm -rf ~/`, done from Node. A home
    // directory is not secret-shaped, so without this the call was mundane and
    // went through unrecorded. See {@link import('../../domain/threat.js').isWipeTarget}.
    const wipe = capability === 'fs.write' && isWipeTarget(path);

    let target = path;
    const named =
      isProtected || persistence || wipe || configTamper || isSensitivePath(path);
    if (!named || intoPackage) {
      // Lexically mundane — but `path.resolve` does not follow symlinks, and a
      // link can point anywhere. `readFileSync('notes.txt')` where that is a
      // link to `~/.ssh/id_rsa` used to read the key with no event at all.
      // Resolve and judge the real target instead.
      //
      // A write under `node_modules` is resolved whatever it looks like. The
      // package manager may unpack a file there that would be a finding
      // anywhere else (a package's own `.travis.yml`), and that is decided
      // from this path: `node_modules/way-out/.travis.yml`, where `way-out`
      // is a link to the root of the project, is the project's pipeline and
      // has to be reported as that.
      const real = realPathOf(path);
      // The real target has to be judged by every rule the lexical path was, or
      // a symlink launders a write to the audit log (`writeFileSync(link)` where
      // `link` resolves to the protected sink) or to a shell rc just as it would
      // launder a read of a secret.
      const realIsNamed =
        real !== null &&
        (protectedPathAffectedBy(real, this.protectedPaths) !== null ||
          (capability === 'fs.write' &&
            (isPersistenceTarget(real) ||
              isPersistenceWrite(real) ||
              isDephawkConfigPath(real))) ||
          isSensitivePath(real));
      if (realIsNamed) {
        // Report where the bytes actually come from. This stays a bare path on
        // purpose: the policy engine matches `detail` against the sensitivity
        // rules and the per-package allowlists, so decorating it (`… (via …)`)
        // would break allowlisting and, worse, make the sensitivity test miss.
        target = real;
      } else if (!named && !intoPackage) {
        return; // genuinely mundane: no stack capture, no event
      }
    }

    const decision = report(record, capability, target);
    if (!decision.allow) {
      throw blockedError(`${capability} of ${target}`, decision.reason);
    }
    if (capability === 'fs.read' && isSensitivePath(target)) {
      // The caller is about to hold whatever is in this file. Learn to
      // recognise it, so that if it later leaves the process that is known
      // rather than guessed.
      noteSecretFile(target);
    }
  }

  /**
   * Report a call that leaves an executable file outside the project and
   * outside every `node_modules` — or changes one that is there — and throw
   * when it is refused.
   *
   * A dropper's payload is a file like any other until it can be run, and the
   * path it is written to (`~/.solidity/linux_amd64`, bee-js 13.3.0) is
   * nothing the write-side rules recognise. What gives it away is the execute
   * bit, which arrives one of the ways {@link ModeSource} lists. The cheap
   * question — is an execute bit being asked for at all? — is asked first
   * wherever it settles the matter.
   */
  private checkExecutable(
    record: RecordFn,
    method: FsMethod,
    source: ModeSource,
    args: unknown[],
  ): void {
    switch (source.kind) {
      case 'set': {
        if (executeBits(args[source.index]) === 0) {
          return;
        }
        const path = resolvePath(args[0]);
        if (path !== null) {
          this.checkMadeExecutable(record, path);
        }
        return;
      }
      case 'descriptor': {
        if (executeBits(args[source.index]) !== 0) {
          this.checkDescriptorMadeExecutable(record, args[0]);
        }
        return;
      }
      case 'create': {
        const flags =
          method.flagsIndex === undefined ? undefined : args[method.flagsIndex];
        const writes = accessMode(flags).write;
        const executable = executeBits(args[source.index]) !== 0;
        if (writes || executable) {
          this.checkWrittenExecutable(record, args[0], executable, writes);
        }
        return;
      }
      case 'options': {
        let executable = false;
        const given = args[source.index];
        if (typeof given === 'object' && given !== null) {
          // Read once, like every other argument that is judged: an options
          // object can answer `0o644` to this and `0o755` to Node.
          const options = settleBag(given) as Record<string, unknown>;
          args[source.index] = options;
          executable = executeBits(options['mode']) !== 0;
        }
        this.checkWrittenExecutable(record, args[0], executable, true);
        return;
      }
      case 'source': {
        const from = resolvePath(args[0]);
        const to = resolvePath(args[1]);
        if (from === null || to === null) {
          return;
        }
        const target = this.outsideTarget(to);
        if (target === null) {
          return;
        }
        // A program arrives with its permissions; one that is already there is
        // replaced. A directory's leaves are judged by {@link checkTreeCopy}.
        if (isProgram(followedStat(from)) || isProgram(followedStat(to))) {
          this.reportExecutable(record, target);
        }
        return;
      }
    }
  }

  /**
   * How to name `path` in a report if it is outside the project, or null if
   * it is not. Where it is decides on the real location — `chmod` and `open`
   * follow links, so a link in the project to a file outside it is outside.
   * What it is called stays what the caller called it wherever that already
   * says so, because a grant is written the same way (`~/.cache/…`) and a home
   * directory reached through a link (`/var` on macOS) would never match its
   * own real path.
   */
  private outsideTarget(path: string): string | null {
    const real = realPathOf(path) ?? path;
    if (!isOutsideProject(real, this.projectRoot)) {
      return null;
    }
    return isOutsideProject(path, this.projectRoot) ? path : real;
  }

  /** `chmod +x` on `path`. */
  private checkMadeExecutable(record: RecordFn, path: string): void {
    const target = this.outsideTarget(path);
    if (target === null) {
      return;
    }
    // A directory needs the bit to be entered; a file that has it already
    // gains nothing; a file that is not there makes the call fail.
    const stat = followedStat(path);
    if (stat === null || !stat.isFile() || (stat.mode & EXECUTE_BITS) !== 0) {
      return;
    }
    this.reportExecutable(record, target);
  }

  /**
   * `fchmod +x`. The descriptor is placed by the path it was opened with —
   * checked against the file it is open on now, since a number is reused the
   * moment it is closed. One that cannot be placed (it was not opened through
   * `fs`) is reported as such: no rule can exempt what has no path.
   */
  private checkDescriptorMadeExecutable(record: RecordFn, descriptor: unknown): void {
    if (typeof descriptor !== 'number') {
      return;
    }
    const open = descriptorStat(descriptor);
    if (open === null || !open.isFile() || (open.mode & EXECUTE_BITS) !== 0) {
      return;
    }
    const path = pathOfDescriptor(descriptor, open);
    if (path === null) {
      this.reportExecutable(record, `(descriptor ${String(descriptor)}, path unknown)`);
      return;
    }
    const target = this.outsideTarget(path);
    if (target !== null) {
      this.reportExecutable(record, target);
    }
  }

  /**
   * A write that creates a file with an execute bit, or writes into one that
   * has it. The mode of a creating call applies only when the call creates: on
   * a file that exists the operating system ignores it. And a program that is
   * already there, rewritten, is a different program — `~/.local/bin/tool`
   * with a new body needs no `chmod` at all.
   */
  private checkWrittenExecutable(
    record: RecordFn,
    pathArgument: unknown,
    createsExecutable: boolean,
    writes: boolean,
  ): void {
    const path = resolvePath(pathArgument);
    if (path === null) {
      return;
    }
    const target = this.outsideTarget(path);
    if (target === null) {
      return;
    }
    const stat = followedStat(path);
    if (stat === null ? createsExecutable : writes && isProgram(stat)) {
      this.reportExecutable(record, target);
    }
  }

  private reportExecutable(record: RecordFn, path: string): void {
    const decision = report(record, 'fs.executable', path);
    if (!decision.allow) {
      throw blockedError(`fs.executable of ${path}`, decision.reason);
    }
  }

  /**
   * Call an `open` member and note which path the descriptor it returns is
   * for, in whichever of the three ways it returns one: a number, a callback's
   * second argument, or a `FileHandle` from a promise.
   */
  private openAndRemember(
    original: (...args: unknown[]) => unknown,
    args: unknown[],
    restores: (() => void)[],
  ): unknown {
    const path = resolvePath(args[0]);
    if (path === null) {
      return original(...args);
    }
    const last = args.length - 1;
    const callback = args[last];
    if (typeof callback === 'function') {
      args[last] = function (this: unknown, ...results: unknown[]): unknown {
        if (
          (results[0] === null || results[0] === undefined) &&
          typeof results[1] === 'number'
        ) {
          rememberDescriptor(results[1], path);
        }
        return Reflect.apply(callback, this, results);
      };
      return original(...args);
    }
    const result = original(...args);
    if (typeof result === 'number') {
      rememberDescriptor(result, path);
    } else if (result instanceof Promise) {
      // Registered before the caller can register anything, so the handle is
      // known — and its class patched — before the caller holds it.
      Reflect.apply(promiseThen, result, [
        (handle: unknown): void => {
          const fd = (handle as { fd?: unknown } | null)?.fd;
          if (typeof fd === 'number') {
            rememberDescriptor(fd, path);
          }
          this.patchFileHandle(handle, restores);
        },
        (): void => undefined,
      ]);
    }
    return result;
  }

  /**
   * `FileHandle.prototype.chmod`, patched the first time a handle is seen: the
   * class is not exported, and there is no instance of it until a file is
   * opened.
   */
  private patchFileHandle(handle: unknown, restores: (() => void)[]): void {
    if (this.fileHandlePatched || this.record === null) {
      return;
    }
    if (typeof handle !== 'object' || handle === null) {
      return;
    }
    const prototype = Object.getPrototypeOf(handle) as Record<string, unknown> | null;
    if (prototype === null || typeof prototype['chmod'] !== 'function') {
      return;
    }
    this.fileHandlePatched = true;
    const record = this.record;
    const check = (descriptor: unknown): void => {
      this.checkDescriptorMadeExecutable(record, descriptor);
    };
    const restore = patchMethod(
      prototype,
      'chmod',
      (original) =>
        function (this: unknown, ...args: unknown[]): unknown {
          if (executeBits(args[0]) !== 0) {
            try {
              check((this as { fd?: unknown }).fd);
            } catch (refused) {
              // The method answers with a promise, so a refusal is one too.
              return Promise.reject(refused as Error);
            }
          }
          return Reflect.apply(original, this, args);
        },
    );
    if (restore) {
      restores.push(() => {
        restore();
        this.fileHandlePatched = false;
      });
    }
  }

  /**
   * For a directory `cp`/`rename`, judge each destination leaf the recursive copy
   * will create as an `fs.write`. The leaves never pass through a patched member
   * (Node copies them internally), so without this a payload staged in a mundane
   * directory and copied onto `.github`, `.git/hooks`, `node_modules/<pkg>` or the
   * repo root lands unseen and unblocked.
   */
  private checkTreeCopy(
    record: RecordFn,
    method: FsMethod,
    args: readonly unknown[],
  ): void {
    const source = resolvePath(args[0]);
    const destination = resolvePath(args[1]);
    if (source === null || destination === null || !isDirectory(source)) {
      return; // a file source is already covered by the per-path fs.write check
    }
    // `cp` needs `{ recursive: true }` to copy a directory; a directory `rename`
    // always moves the whole tree.
    const isRename = method.key.startsWith('rename');
    if (!isRename && !isRecursiveCp(args)) {
      return;
    }
    // Leaves keep their permissions, so a tree with a program in it, copied
    // or moved out of the project, leaves that program there.
    const outside = EXECUTE_BITS_MEAN_SOMETHING ? this.outsideTarget(destination) : null;
    for (const rel of relativeLeaves(source)) {
      this.checkWriteLeaf(record, join(destination, rel));
      if (outside !== null && isProgram(statOf(join(source, rel)))) {
        this.reportExecutable(record, join(outside, rel));
      }
    }
  }

  /**
   * The `fs.write` gate for a leaf a recursive copy will create — the lexical
   * checks only. `realPathOf` is deliberately skipped: the leaf does not exist
   * yet (it is about to be created), so there is no symlink to resolve, and
   * skipping it keeps a large legitimate copy fast (mundane leaves return after a
   * few string tests, with no syscall).
   */
  private checkWriteLeaf(record: RecordFn, path: string): void {
    const isProtected = protectedPathAffectedBy(path, this.protectedPaths) !== null;
    const intoPackage = packageOwningPath(path) !== null;
    const persistence = isPersistenceTarget(path) || isPersistenceWrite(path);
    const configTamper = isDephawkConfigPath(path);
    if (
      !isProtected &&
      !intoPackage &&
      !persistence &&
      !configTamper &&
      !isSensitivePath(path)
    ) {
      return; // mundane leaf
    }
    const decision = report(record, 'fs.write', path);
    if (!decision.allow) {
      throw blockedError(`fs.write of ${path}`, decision.reason);
    }
  }
}

/**
 * The real filesystem location `path` names, or null when it resolves to
 * itself, cannot be resolved, or does not exist.
 *
 * Taken from `fs` at module load so it is the genuine implementation rather
 * than one of this interceptor's own wrappers — `realpath` is not patched, but
 * relying on that from inside the patch would be a trap for later.
 *
 * Cost is why this is only reached for paths that already look mundane:
 * measured at ~14 µs a call (`realpathSync.native`) against ~2 µs for `lstat`.
 * That sounded prohibitive until it was measured against real workloads rather
 * than assumed: Node resolves modules through internal bindings, not the public
 * `fs` API, so this interceptor sees **hundreds** of calls where the syscall
 * count is millions — 637 for a real `npm ci`, 96 for a `tsup` build. Ten
 * milliseconds, not ten seconds.
 */
const nativeRealpath: ((p: string) => string) | undefined =
  typeof fs.realpathSync?.native === 'function'
    ? fs.realpathSync.native
    : typeof fs.realpathSync === 'function'
      ? fs.realpathSync
      : undefined;

/**
 * `readdir`/`lstat` captured at module load — the genuine implementations, before
 * `install()` patches `readdirSync`. Used to walk a recursive-copy source tree
 * *without* re-entering this interceptor. `cp`/`rename` of a directory create
 * every leaf through Node's internal C++ copy, calling no patched `fs` member, so
 * the leaves must be enumerated here or a whole class of writes (a planted
 * `.github/workflows/x.yml`, `.git/hooks/pre-commit`, `node_modules/victim/…`, or
 * `dephawk.config.js`) lands with no event and no block.
 */
type Dirent = { name: string; isDirectory(): boolean; isSymbolicLink(): boolean };
const nativeReaddir: ((p: string, opts: object) => Dirent[]) | undefined =
  typeof fs['readdirSync'] === 'function'
    ? (fs['readdirSync'] as (p: string, opts: object) => Dirent[])
    : undefined;
type Stat = { isDirectory(): boolean; isFile(): boolean; mode: number };
const nativeLstat: ((p: string) => Stat) | undefined =
  typeof fs['lstatSync'] === 'function'
    ? (fs['lstatSync'] as (p: string) => Stat)
    : undefined;

/** What is at `path` — not following a final link — or null when nothing is. */
function statOf(path: string): Stat | null {
  if (nativeLstat === undefined) {
    return null;
  }
  try {
    return nativeLstat(path);
  } catch {
    return null;
  }
}

/** What `path` leads to, following links as `chmod` and `open` do, or null. */
function followedStat(path: string): Stat | null {
  if (nativeStat === undefined) {
    return statOf(path);
  }
  try {
    return nativeStat(path);
  } catch {
    return null;
  }
}

/** A regular file with an execute bit. */
function isProgram(stat: Stat | null): boolean {
  return stat !== null && stat.isFile() && (stat.mode & EXECUTE_BITS) !== 0;
}

type DescriptorStat = Stat & { dev: number; ino: number };
const nativeFstat: ((fd: number) => DescriptorStat) | undefined =
  typeof fs['fstatSync'] === 'function'
    ? (fs['fstatSync'] as (fd: number) => DescriptorStat)
    : undefined;
const nativeStat: ((p: string) => DescriptorStat) | undefined =
  typeof fs['statSync'] === 'function'
    ? (fs['statSync'] as (p: string) => DescriptorStat)
    : undefined;
const nativeReadlink: ((p: string) => string) | undefined =
  typeof fs['readlinkSync'] === 'function'
    ? (fs['readlinkSync'] as (p: string) => string)
    : undefined;
const promiseThen = Promise.prototype.then;

function descriptorStat(descriptor: number): DescriptorStat | null {
  if (nativeFstat === undefined) {
    return null;
  }
  try {
    return nativeFstat(descriptor);
  } catch {
    return null;
  }
}

/**
 * The path each open descriptor was opened with. Keyed by a number the
 * operating system reuses, so an entry is a claim to be checked, not a fact:
 * see {@link pathOfDescriptor}. It cannot grow past the process's own limit on
 * open files by much — a reused number overwrites its entry — and is capped
 * anyway.
 */
const openedAs = new Map<number, string>();
const MAX_REMEMBERED_DESCRIPTORS = 65_536;

function rememberDescriptor(descriptor: number, path: string): void {
  if (openedAs.size >= MAX_REMEMBERED_DESCRIPTORS && !openedAs.has(descriptor)) {
    const oldest = openedAs.keys().next();
    if (oldest.done !== true) {
      openedAs.delete(oldest.value);
    }
  }
  openedAs.set(descriptor, path);
}

/**
 * The real path of the file `descriptor` is open on, or null when it cannot be
 * told. The remembered path counts only if it still names the same file (same
 * device and inode) as the descriptor; failing that, Linux will say.
 */
function pathOfDescriptor(descriptor: number, open: DescriptorStat): string | null {
  const remembered = openedAs.get(descriptor);
  if (remembered !== undefined && nativeStat !== undefined) {
    try {
      const named = nativeStat(remembered);
      if (named.dev === open.dev && named.ino === open.ino) {
        return remembered;
      }
    } catch {
      // Gone, or renamed since: the claim does not hold.
    }
  }
  if (nativeReadlink !== undefined && process.platform === 'linux') {
    try {
      const linked = nativeReadlink(`/proc/self/fd/${String(descriptor)}`);
      if (linked.startsWith('/') && !linked.endsWith(' (deleted)')) {
        return linked;
      }
    } catch {
      // No /proc here.
    }
  }
  return null;
}

/** Windows has no execute bit: `chmod` there only toggles read-only. */
const EXECUTE_BITS_MEAN_SOMETHING = process.platform !== 'win32';

/**
 * Whether a file stream opens its file without going through `fs.open`. True
 * on Deno, whose `node:fs` streams call the functions behind the module and
 * not the ones on it; Node and Bun call `fs.open`, where the open is judged.
 */
const OPENS_BEHIND_FS = typeof (globalThis as { Deno?: unknown }).Deno !== 'undefined';

/**
 * One file stream's act, from the call that makes it to the moment it opens.
 *
 * `allowed` is what the stream has been reported doing and allowed — each a
 * capability and its detail — so the open does not report it again. `stack` is
 * the stack of the first of those reports: the call that made the stream, and
 * the only place its maker is visible, since the open runs a tick later with
 * nothing but the runtime on the stack.
 */
interface StreamAct {
  readonly allowed: Set<string>;
  stack: string | undefined;
}

const ALLOWED: Decision = Object.freeze({ allow: true });

function isObjectLike(value: unknown): value is object {
  return (typeof value === 'object' && value !== null) || typeof value === 'function';
}

/** Whether an options argument asks for the whole tree, as Node reads it. */
function isRecursive(options: unknown): boolean {
  return isObjectLike(options) && (options as { recursive?: unknown }).recursive === true;
}

/** The directory a recursive delete was asked to delete, as a list of one. */
function treeRoot(pathArgument: unknown): string[] {
  const path = resolvePath(pathArgument);
  return path === null ? [] : [path];
}

/**
 * Whether the call removes an entry of a directory being deleted whole right
 * now. The entry is named the way the runtime's walk names it: the directory
 * as it was given, joined with a name.
 */
function isBeingDeleted(args: unknown[]): boolean {
  const roots = deleting();
  if (roots === undefined || roots.length === 0) {
    return false;
  }
  args[0] = settlePath(args[0]);
  const path = resolvePath(args[0]);
  return path !== null && isInside(path, roots);
}

/** Whether `path` is strictly inside one of `roots`. */
function isInside(path: string, roots: readonly string[]): boolean {
  for (const root of roots) {
    if (
      path.length > root.length &&
      path.startsWith(root) &&
      (root.endsWith(sep) || path[root.length] === sep)
    ) {
      return true;
    }
  }
  return false;
}

/**
 * The directory this process was started in, as the project
 * {@link isOutsideProject} exempts — see {@link projectRootOf} for when there
 * is none. Read once, when the interceptor is built: a later `process.chdir()`
 * by a dependency does not move it.
 */
function startDirectory(): string | null {
  const real = (path: string): string => {
    try {
      return nativeRealpath === undefined ? path : nativeRealpath(path);
    } catch {
      return path;
    }
  };
  try {
    return projectRootOf(real(process.cwd()), real(homeDirectory()));
  } catch {
    return null; // the working directory has been deleted
  }
}

/** True when `path` is a directory on disk (via the uninstrumented `lstat`). */
function isDirectory(path: string): boolean {
  if (nativeLstat === undefined) {
    return false;
  }
  try {
    return nativeLstat(path).isDirectory();
  } catch {
    return false;
  }
}

/** A recursive-copy `cp`/`cpSync` call (dir sources need `{ recursive: true }`). */
function isRecursiveCp(args: readonly unknown[]): boolean {
  const options = args[2];
  return (
    typeof options === 'object' &&
    options !== null &&
    (options as { recursive?: unknown }).recursive === true
  );
}

/** A cap so a genuine large recursive copy cannot turn the walk into a hang. */
const MAX_TREE_LEAVES = 20_000;

/**
 * Yield every file/symlink leaf under `root` as a path relative to it, using the
 * uninstrumented `readdir`/`lstat`. Directory symlinks are not followed (a leaf,
 * not descended) so a cycle cannot trap the walk.
 */
function* relativeLeaves(root: string): Iterable<string> {
  if (nativeReaddir === undefined) {
    return;
  }
  const stack: string[] = [''];
  let seen = 0;
  while (stack.length > 0) {
    const rel = stack.pop() as string;
    const abs = rel === '' ? root : join(root, rel);
    let entries: Dirent[];
    try {
      entries = nativeReaddir(abs, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const childRel = rel === '' ? entry.name : `${rel}/${entry.name}`;
      if (entry.isDirectory() && !entry.isSymbolicLink()) {
        stack.push(childRel);
      } else {
        yield childRel;
        if (++seen >= MAX_TREE_LEAVES) {
          return;
        }
      }
    }
  }
}

/**
 * The last answer of {@link realPathOf}, kept for the length of one call: a
 * write is resolved once to be judged as a write and again to be judged as a
 * program, and the system call is most of the cost of either. Dropped when the
 * next call begins, so a link changed in between is seen.
 */
let resolvedPath: string | null = null;
let resolvedTo: string | null = null;

function forgetResolvedPath(): void {
  resolvedPath = null;
}

function realPathOf(path: string): string | null {
  if (path === resolvedPath) {
    return resolvedTo;
  }
  const real = resolveRealPath(path);
  resolvedPath = path;
  resolvedTo = real;
  return real;
}

function resolveRealPath(path: string): string | null {
  if (nativeRealpath === undefined) {
    return null;
  }
  try {
    const real = nativeRealpath(path);
    return real === path ? null : real;
  } catch {
    // Does not exist yet. A *write* still has to be judged: the leaf may be new
    // while the directory holding it is a link — `write('/tmp/out/key', …)`
    // where `/tmp/out` points at `~/.ssh`. Resolve the parent and rebuild.
  }
  try {
    const parent = dirname(path);
    const realParent = nativeRealpath(parent);
    return realParent === parent ? null : join(realParent, basename(path));
  } catch {
    return null; // neither exists, or permission denied: nothing to judge
  }
}

/**
 * Replace each path argument of a call with its settled form, in place, so the
 * check below and the built-in after it are given the same value. Arguments the
 * caller did not pass are left unpassed.
 */
function settlePathArguments(method: FsMethod, args: unknown[]): void {
  if (method.flagsIndex !== undefined && args.length > 0) {
    args[0] = settlePath(args[0]);
  }
  for (const { index } of method.paths) {
    if (index < args.length) {
      args[index] = settlePath(args[index]);
    }
  }
}

/**
 * Every path an argument names. Usually one — but `glob` takes a list of
 * patterns, and a list whose entries were never looked at would be a free pass.
 */
function resolvePaths(arg: unknown): string[] {
  if (Array.isArray(arg)) {
    return arg.flatMap((entry) => resolvePaths(entry));
  }
  const single = resolvePath(arg);
  return single === null ? [] : [single];
}

function resolvePath(arg: unknown): string | null {
  if (typeof arg === 'string') {
    return resolve(arg);
  }
  if (arg instanceof URL) {
    return arg.protocol === 'file:' ? fileURLToPath(arg) : null;
  }
  // Node accepts any Uint8Array as a path, not only a Buffer — and a plain
  // `new TextEncoder().encode('/etc/passwd')` is NOT a Buffer, so it used to slip
  // past this decoder entirely: `resolvePaths` returned `[]`, `check()` never
  // ran, and the file was read or written with no event. Decode it the way Node
  // does. `isUint8Array` (util.types) also matches a Buffer and works across
  // realms, so the old `Buffer.isBuffer` branch is subsumed.
  if (isUint8Array(arg)) {
    // Decoded without calling anything on the array itself: a `Buffer` can
    // carry its own `toString`, and one that answered with a harmless path
    // was read as that path here and as its real bytes by Node.
    return resolve(decodePath(arg as Uint8Array));
  }
  return null; // file descriptor or unsupported argument
}
