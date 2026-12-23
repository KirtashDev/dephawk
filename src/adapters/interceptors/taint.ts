/**
 * What dephawk knows about the secrets in this process, and about who is
 * behind each connection — the state the egress interceptor works from.
 *
 * Module-level, like the surface registry in `support.ts`, because the facts
 * arrive from interceptors that know nothing about each other: the fs one sees
 * a credentials file being read, the env one sees a token being set, the socket
 * one sees who opened a connection, and only the egress one sees the write
 * where all of it matters.
 *
 * Nothing here holds a secret's value. A source is read, cut into the tokens
 * worth recognising, and handed to the
 * {@link import('../../domain/fingerprint.js').FingerprintIndex}, which keeps
 * hashes.
 */
import {
  FingerprintIndex,
  type FingerprintMatch,
  type ScanCarry,
} from '../../domain/fingerprint.js';
import { envSource, fileSource } from '../../domain/flow.js';
import { extractHost } from '../../domain/host.js';
import { envSecretTokens, extractSecretTokens } from '../../domain/secret-token.js';
import { isSensitiveEnv, looksLikeSecretValue } from '../../domain/sensitivity.js';
import { isCiIdentityEnv } from '../../domain/threat.js';
import { loadBuiltin } from './support.js';

interface FileStat {
  isFile(): boolean;
  readonly size: number;
  readonly mtimeMs: number;
}

// Taken here, at module load, before any interceptor is installed: these are
// the real functions, so reading a secret file to fingerprint it is not itself
// recorded as a read of that file.
const fs = loadBuiltin('node:fs') as {
  readFileSync(path: string, encoding: string): string;
  statSync(path: string): FileStat;
};
const readFileSync = fs.readFileSync;
const statSync = fs.statSync;

/** A credentials file is small. Anything larger is not read at all. */
const MAX_FILE_BYTES = 1024 * 1024;

/** How many files, and how many dialled hosts, are remembered. */
const MAX_FILES = 512;
const MAX_HOSTS = 128;

const index = new FingerprintIndex();
let active = false;

/** path → `mtime:size` of the version already fingerprinted. */
const files = new Map<string, string>();

interface SocketNote {
  readonly detail: string;
  readonly stack: string;
}
let sockets = new WeakMap<object, SocketNote>();
let requests = new WeakMap<object, string>();
/**
 * The same, keyed by the native handle under a socket. Written once per
 * handle and never replaced: a handle connects once, and what dephawk saw it
 * being connected to must not be something a later call can talk it out of.
 */
let handles = new WeakMap<object, SocketNote>();
/** Who last called `send` on the datagram socket over each native handle. */
let senders = new WeakMap<object, string>();
const hosts = new Map<string, string>();

/**
 * Begin tracking, seeded with the secrets already in `env`. Returns the
 * function that stops it and forgets everything.
 *
 * `env` must be the real environment, not the monitored proxy: this runs at
 * install, and reading every secret through the proxy would report dephawk as
 * the one reading them.
 */
export function startTaint(
  env: Readonly<Record<string, string | undefined>>,
): () => void {
  active = true;
  for (const name of Object.keys(env)) {
    noteEnvSecret(name, env[name]);
  }
  return () => {
    active = false;
    index.clear();
    files.clear();
    hosts.clear();
    sockets = new WeakMap();
    requests = new WeakMap();
    handles = new WeakMap();
    senders = new WeakMap();
  };
}

/** Whether any secret is registered — false means a scan would find nothing. */
export function tracking(): boolean {
  return active && index.windows > 0;
}

/** How many fingerprint windows are held, for `dephawk doctor`. */
export function trackedWindows(): number {
  return index.windows;
}

/**
 * Register an environment variable's value, if the variable is a secret — by
 * its name, or because the value itself carries a credential.
 */
export function noteEnvSecret(name: string, value: unknown): void {
  if (!active || typeof value !== 'string' || value.length === 0) {
    return;
  }
  if (!isSensitiveEnv(name) && !isCiIdentityEnv(name) && !looksLikeSecretValue(value)) {
    return;
  }
  const label = envSource(name);
  for (const token of envSecretTokens(value)) {
    index.add(label, token);
  }
}

/**
 * Register the secrets inside a file that was just read. Called for a read the
 * fs interceptor already judged sensitive and allowed; reads the file a second
 * time, through the unpatched `fs`, rather than tapping every way a caller can
 * receive the bytes (a string, a stream, a descriptor, a `Blob`).
 */
export function noteSecretFile(path: string): void {
  if (!active || index.full) {
    return;
  }
  try {
    const stat = statSync(path);
    if (!stat.isFile() || stat.size === 0 || stat.size > MAX_FILE_BYTES) {
      return;
    }
    const version = `${stat.mtimeMs}:${stat.size}`;
    if (files.get(path) === version) {
      return;
    }
    remember(files, path, version, MAX_FILES);
    const label = fileSource(path);
    for (const token of extractSecretTokens(readFileSync(path, 'latin1'))) {
      index.add(label, token);
    }
  } catch {
    // Unreadable, gone, or not a path at all: nothing to recognise later.
  }
}

/** The registered secrets present in `data` — see {@link FingerprintIndex.scan}. */
export function scanOutbound(
  data: string | Uint8Array,
  carry?: ScanCarry,
): readonly FingerprintMatch[] {
  return index.scan(data, carry);
}

/** Remember where a socket was pointed and who pointed it. */
export function noteSocket(socket: unknown, detail: string, stack: string): void {
  if (active && typeof socket === 'object' && socket !== null) {
    sockets.set(socket, { detail, stack });
  }
}

/**
 * Remember where a native handle was pointed — the first time only. See
 * {@link handles}.
 */
export function noteHandle(handle: unknown, detail: string, stack: string): void {
  if (active && typeof handle === 'object' && handle !== null && !handles.has(handle)) {
    handles.set(handle, { detail, stack });
  }
}

/** What {@link noteHandle} recorded for `handle`, if anything. */
export function handleNote(
  handle: unknown,
): { readonly detail: string; readonly stack: string } | undefined {
  return typeof handle === 'object' && handle !== null ? handles.get(handle) : undefined;
}

/**
 * Remember who is sending on a datagram socket. The native send often happens
 * a tick later — after the socket has bound, or its target has resolved — from
 * a callback with nobody on the stack.
 */
export function noteDatagramSender(handle: unknown, stack: string): void {
  if (active && typeof handle === 'object' && handle !== null) {
    senders.set(handle, stack);
  }
}

/** What {@link noteDatagramSender} last recorded for `handle`. */
export function datagramSender(handle: object): string | undefined {
  return senders.get(handle);
}

/** Remember who built an HTTP request, and who last dialled its host. */
export function noteRequest(request: unknown, detail: string, stack: string): void {
  if (!active) {
    return;
  }
  if (typeof request === 'object' && request !== null) {
    requests.set(request, stack);
  }
  remember(hosts, extractHost(detail), stack, MAX_HOSTS);
}

/** Where a socket was pointed when it was connected, if dephawk saw that. */
export function socketTarget(socket: object): string | undefined {
  return sockets.get(socket)?.detail;
}

/**
 * Who may be behind a write to `socket`, most specific first: the HTTP request
 * it is currently carrying, whoever opened it, whoever last asked for that
 * host. Each is a stack captured when that happened.
 */
export function writersOf(
  socket: object | undefined,
  destination: string,
  handle?: object,
): readonly string[] {
  const stacks: string[] = [];
  try {
    const message = (socket as { _httpMessage?: unknown } | undefined)?._httpMessage;
    if (typeof message === 'object' && message !== null) {
      const request = requests.get(message);
      if (request !== undefined) {
        stacks.push(request);
      }
    }
  } catch {
    /* a hostile getter on the socket — the other two still stand */
  }
  // The handle's own record first: it cannot have been rewritten since.
  const opener =
    (handle === undefined ? undefined : handles.get(handle)?.stack) ??
    (socket === undefined ? undefined : sockets.get(socket)?.stack);
  if (opener !== undefined) {
    stacks.push(opener);
  }
  const dialled = hosts.get(extractHost(destination));
  if (dialled !== undefined) {
    stacks.push(dialled);
  }
  return stacks;
}

/** A bounded map: the oldest entry goes when a new one would exceed `limit`. */
function remember(
  map: Map<string, string>,
  key: string,
  value: string,
  limit: number,
): void {
  map.delete(key);
  if (map.size >= limit) {
    const oldest = map.keys().next();
    if (oldest.done !== true) {
      map.delete(oldest.value);
    }
  }
  map.set(key, value);
}
