import {
  packumentPath,
  parseChanges,
  parseHead,
  RegistryFeedError,
  type ChangeBatch,
} from '../../domain/registry-feed.js';

/**
 * Reads the public npm registry: what changed, and the document for a package.
 *
 * What is sent is a sequence number, or a package name the registry itself
 * just listed — nothing about this machine or what is on it.
 */
export const NPM_REPLICATE = 'https://replicate.npmjs.com/registry';
export const NPM_REGISTRY = 'https://registry.npmjs.org';

export type RegistryFetch = (
  url: string,
  init?: { headers?: Record<string, string>; signal?: AbortSignal },
) => Promise<{
  ok: boolean;
  status: number;
  headers: { get(name: string): string | null };
  json(): Promise<unknown>;
}>;

export interface RegistryOptions {
  readonly replicate?: string;
  readonly registry?: string;
  readonly fetch?: RegistryFetch;
  readonly timeoutMs?: number;
  /** A package document larger than this is not downloaded. */
  readonly maxBytes?: number;
  readonly userAgent?: string;
}

export interface Registry {
  /** The sequence number the registry is at now. */
  head(): Promise<number>;
  /** The `limit` most recent changes. */
  recent(limit: number): Promise<ChangeBatch>;
  /** Up to `limit` changes after `seq`, oldest first. */
  since(seq: number, limit: number): Promise<ChangeBatch>;
  /** A package's document; `null` when there is no such package. */
  packument(name: string): Promise<unknown>;
}

const DEFAULT_TIMEOUT_MS = 20_000;
const DEFAULT_MAX_BYTES = 40 * 1024 * 1024;

export function createRegistry(options: RegistryOptions = {}): Registry {
  const replicate = (options.replicate ?? NPM_REPLICATE).replace(/\/+$/, '');
  const registry = (options.registry ?? NPM_REGISTRY).replace(/\/+$/, '');
  const fetcher = options.fetch ?? (globalThis.fetch as unknown as RegistryFetch);
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const headers = {
    accept: 'application/json',
    'user-agent': options.userAgent ?? 'dephawk',
  };

  async function get(url: string, what: string): Promise<unknown> {
    let response;
    try {
      response = await fetcher(url, { headers, signal: AbortSignal.timeout(timeoutMs) });
    } catch (error) {
      throw new RegistryFeedError(
        `${what} could not be read (${error instanceof Error ? error.message : String(error)})`,
      );
    }
    if (response.status === 404) {
      return null;
    }
    if (!response.ok) {
      throw new RegistryFeedError(
        `${what}: the registry answered ${String(response.status)}`,
      );
    }
    const length = Number(response.headers.get('content-length') ?? '0');
    if (length > maxBytes) {
      throw new RegistryFeedError(
        `${what} is ${String(Math.round(length / 1024 / 1024))} MB, more than is read`,
      );
    }
    try {
      return await response.json();
    } catch {
      throw new RegistryFeedError(`${what}: the registry did not answer in JSON`);
    }
  }

  const count = (limit: number): string =>
    String(Math.max(1, Math.min(10_000, Math.floor(limit))));

  return {
    async head() {
      return parseHead(await get(`${replicate}/`, 'the registry'));
    },
    async recent(limit) {
      const batch = parseChanges(
        await get(
          `${replicate}/_changes?descending=true&limit=${count(limit)}`,
          'the registry’s changes',
        ),
      );
      return { ...batch, changes: [...batch.changes].sort((a, b) => a.seq - b.seq) };
    },
    async since(seq, limit) {
      return parseChanges(
        await get(
          `${replicate}/_changes?since=${String(Math.max(0, Math.floor(seq)))}&limit=${count(limit)}`,
          'the registry’s changes',
        ),
      );
    },
    packument(name) {
      return get(`${registry}/${packumentPath(name)}`, name);
    },
  };
}
