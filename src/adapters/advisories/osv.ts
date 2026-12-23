import type { LockedPackage } from '../../domain/lockfile.js';
import { stripControlChars } from '../../domain/redact.js';

/**
 * Asks an OSV database which of a list of packages have been published as
 * **malware**.
 *
 * OSV (osv.dev) serves, among everything else, the OpenSSF malicious-packages
 * advisories: one record per package version known to be malicious, with an id
 * that starts `MAL-`. That is the open equivalent of the feeds install
 * firewalls are built on. It answers a batch of `name@version` queries with
 * the ids that apply to each, and those are filtered to `MAL-` here: an
 * ordinary vulnerability is a reason to upgrade, not a reason to refuse an
 * install, and `npm audit` already reports those.
 *
 * What is sent: the names and versions given, and nothing else — no project
 * name, no paths, no token. Callers decide which packages those are
 * ({@link import('../../domain/lockfile.js').isPublicPackage}).
 */
export const OSV_ENDPOINT = 'https://api.osv.dev';

/** A package version the feed says is malware. */
export interface MaliciousPackage {
  readonly name: string;
  readonly version: string;
  /** The advisories that say so, e.g. `MAL-2025-1234`. */
  readonly ids: readonly string[];
  /** The first advisory's one-line summary, when it could be fetched. */
  readonly summary?: string;
}

export type Fetch = (
  url: string,
  init?: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    signal?: AbortSignal;
  },
) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

export interface AdvisoryOptions {
  /** Base URL of an OSV-compatible API. Defaults to {@link OSV_ENDPOINT}. */
  readonly endpoint?: string;
  readonly fetch?: Fetch;
  /** Per-request timeout. */
  readonly timeoutMs?: number;
  /** Queries per request. */
  readonly batchSize?: number;
}

/** The feed could not be asked, or did not answer in the shape expected. */
export class AdvisoryFeedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AdvisoryFeedError';
  }
}

const MALWARE_ID = /^MAL-/;
const DEFAULT_BATCH = 500;
const DEFAULT_TIMEOUT_MS = 15_000;
/** A query's pages are followed this far; more than this is not a real answer. */
const MAX_PAGES = 20;
/** Summaries are fetched for this many findings; the rest are listed by id. */
const MAX_SUMMARIES = 25;
const SUMMARY_LENGTH = 160;

interface Query {
  readonly package: { readonly name: string; readonly ecosystem: 'npm' };
  readonly version: string;
  page_token?: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

async function post(
  send: Fetch,
  url: string,
  body: unknown,
  timeoutMs: number,
): Promise<unknown> {
  let response;
  try {
    response = await send(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    throw new AdvisoryFeedError(
      `no answer from ${url}: ${error instanceof Error ? error.message : 'request failed'}`,
    );
  }
  if (!response.ok) {
    throw new AdvisoryFeedError(`${url} answered ${String(response.status)}`);
  }
  try {
    return await response.json();
  } catch {
    throw new AdvisoryFeedError(`${url} did not answer with JSON`);
  }
}

/** One batch: the `MAL-` ids for each package, in the order given. */
async function askBatch(
  send: Fetch,
  endpoint: string,
  packages: readonly LockedPackage[],
  timeoutMs: number,
): Promise<string[][]> {
  const ids: string[][] = packages.map(() => []);
  let pending = packages.map((pkg, index) => ({
    index,
    query: {
      package: { name: pkg.name, ecosystem: 'npm' as const },
      version: pkg.version,
    } as Query,
  }));

  for (let page = 0; pending.length > 0 && page < MAX_PAGES; page++) {
    const answer = await post(
      send,
      `${endpoint}/v1/querybatch`,
      { queries: pending.map((entry) => entry.query) },
      timeoutMs,
    );
    const results = isRecord(answer) ? answer['results'] : undefined;
    if (!Array.isArray(results) || results.length !== pending.length) {
      throw new AdvisoryFeedError(
        `${endpoint} answered ${String(Array.isArray(results) ? results.length : 0)} results for ${String(pending.length)} queries`,
      );
    }
    const more: typeof pending = [];
    results.forEach((result: unknown, position) => {
      const entry = pending[position]!;
      // An answer that is not in the shape the feed documents is not "nothing
      // listed": it is no answer, and must not be read as a clean one.
      const vulns = isRecord(result) ? result['vulns'] : null;
      if (!isRecord(result) || (vulns !== undefined && !Array.isArray(vulns))) {
        throw malformed(endpoint);
      }
      for (const vuln of vulns ?? []) {
        const id = isRecord(vuln) ? vuln['id'] : undefined;
        if (typeof id !== 'string') {
          throw malformed(endpoint);
        }
        if (MALWARE_ID.test(id)) {
          ids[entry.index]!.push(id);
        }
      }
      const token = result['next_page_token'];
      if (typeof token === 'string' && token.length > 0) {
        more.push({ index: entry.index, query: { ...entry.query, page_token: token } });
      }
    });
    pending = more;
  }
  if (pending.length > 0) {
    // Still more to read after this many pages: what was read is part of an
    // answer, and part of an answer cannot say "none listed".
    throw new AdvisoryFeedError(
      `${endpoint} had more than ${String(MAX_PAGES)} pages of advisories for one package — not read to the end`,
    );
  }
  return ids;
}

const malformed = (endpoint: string): AdvisoryFeedError =>
  new AdvisoryFeedError(`${endpoint} answered in a shape this version does not know`);

async function summaryOf(
  send: Fetch,
  endpoint: string,
  id: string,
  timeoutMs: number,
): Promise<string | undefined> {
  try {
    const response = await send(`${endpoint}/v1/vulns/${encodeURIComponent(id)}`, {
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) {
      return undefined;
    }
    const record = await response.json();
    const summary = isRecord(record) ? record['summary'] : undefined;
    if (typeof summary !== 'string' || summary.length === 0) {
      return undefined;
    }
    // Text written by whoever filed the advisory, about to be printed to a
    // terminal: one line, no escape sequences, no essay.
    const line = stripControlChars(summary).replace(/\s+/g, ' ').trim();
    return line.length > SUMMARY_LENGTH ? `${line.slice(0, SUMMARY_LENGTH - 1)}…` : line;
  } catch {
    return undefined; // the finding stands without its description
  }
}

/**
 * The packages among `packages` that the feed says are malware.
 * Throws {@link AdvisoryFeedError} when the feed cannot be asked.
 */
export async function findMalicious(
  packages: readonly LockedPackage[],
  options: AdvisoryOptions = {},
): Promise<MaliciousPackage[]> {
  const endpoint = (options.endpoint ?? OSV_ENDPOINT).replace(/\/+$/, '');
  const send = options.fetch ?? (globalThis.fetch as unknown as Fetch | undefined);
  if (typeof send !== 'function') {
    throw new AdvisoryFeedError('this runtime has no fetch()');
  }
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const size = Math.max(1, options.batchSize ?? DEFAULT_BATCH);

  const found: MaliciousPackage[] = [];
  for (let start = 0; start < packages.length; start += size) {
    const batch = packages.slice(start, start + size);
    const ids = await askBatch(send, endpoint, batch, timeoutMs);
    batch.forEach((pkg, index) => {
      const mine = ids[index]!;
      if (mine.length > 0) {
        found.push({ name: pkg.name, version: pkg.version, ids: [...new Set(mine)] });
      }
    });
  }

  return Promise.all(
    found.map(async (hit, index) => {
      if (index >= MAX_SUMMARIES) {
        return hit;
      }
      const summary = await summaryOf(send, endpoint, hit.ids[0]!, timeoutMs);
      return summary === undefined ? hit : { ...hit, summary };
    }),
  );
}
