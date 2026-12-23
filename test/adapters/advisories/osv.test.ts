import { describe, it, expect } from 'vitest';
import {
  AdvisoryFeedError,
  findMalicious,
  type Fetch,
} from '../../../src/adapters/advisories/osv.js';

interface Call {
  url: string;
  body: unknown;
}

/** A feed that knows `bad` (name@version → ids) and records what it is asked. */
function feed(
  bad: Record<string, string[]>,
  summaries: Record<string, string> = {},
): { fetch: Fetch; calls: Call[] } {
  const calls: Call[] = [];
  const fetch: Fetch = async (url, init) => {
    const body: unknown = init?.body === undefined ? undefined : JSON.parse(init.body);
    calls.push({ url, body });
    if (url.endsWith('/v1/querybatch')) {
      const queries = (
        body as { queries: { package: { name: string }; version: string }[] }
      ).queries;
      return {
        ok: true,
        status: 200,
        json: async () => ({
          results: queries.map((query) => {
            const ids = bad[`${query.package.name}@${query.version}`];
            return ids === undefined
              ? {}
              : { vulns: ids.map((id) => ({ id, modified: 'x' })) };
          }),
        }),
      };
    }
    const id = decodeURIComponent(url.slice(url.lastIndexOf('/') + 1));
    return { ok: true, status: 200, json: async () => ({ id, summary: summaries[id] }) };
  };
  return { fetch, calls };
}

const pkg = (name: string, version = '1.0.0') => ({ name, version });

describe('findMalicious', () => {
  it('returns the packages with a MAL- advisory, and only those', async () => {
    const { fetch } = feed(
      {
        'evil@1.0.0': ['MAL-2025-1', 'GHSA-aaaa-bbbb-cccc'],
        'merely-vulnerable@1.0.0': ['GHSA-xxxx-yyyy-zzzz', 'CVE-2024-0001'],
      },
      { 'MAL-2025-1': 'Malicious code in evil (npm)' },
    );

    const found = await findMalicious(
      [pkg('fine'), pkg('evil'), pkg('merely-vulnerable')],
      { fetch, endpoint: 'https://feed.example.test/' },
    );

    expect(found).toEqual([
      {
        name: 'evil',
        version: '1.0.0',
        ids: ['MAL-2025-1'],
        summary: 'Malicious code in evil (npm)',
      },
    ]);
  });

  it('sends names, versions and the ecosystem — and nothing else', async () => {
    const { fetch, calls } = feed({});
    await findMalicious([pkg('@scope/tool', '2.0.1')], {
      fetch,
      endpoint: 'https://feed.example.test',
    });

    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://feed.example.test/v1/querybatch');
    expect(calls[0]?.body).toEqual({
      queries: [{ package: { name: '@scope/tool', ecosystem: 'npm' }, version: '2.0.1' }],
    });
  });

  it('asks in batches, and keeps each answer with its package', async () => {
    const { fetch, calls } = feed({
      'p3@1.0.0': ['MAL-2025-3'],
      'p7@1.0.0': ['MAL-2025-7'],
    });
    const packages = Array.from({ length: 9 }, (_, index) => pkg(`p${String(index)}`));

    const found = await findMalicious(packages, { fetch, batchSize: 4 });

    expect(calls.filter((call) => call.url.endsWith('/v1/querybatch'))).toHaveLength(3);
    expect(found.map((hit) => hit.name)).toEqual(['p3', 'p7']);
  });

  it('follows a page token for the queries that have one', async () => {
    const asked: unknown[] = [];
    const fetch: Fetch = async (url, init) => {
      if (!url.endsWith('/v1/querybatch')) {
        return { ok: true, status: 200, json: async () => ({}) };
      }
      const body = JSON.parse(init?.body ?? '{}') as {
        queries: { page_token?: string }[];
      };
      asked.push(body);
      const first = body.queries[0]?.page_token === undefined;
      return {
        ok: true,
        status: 200,
        json: async () =>
          first
            ? { results: [{ vulns: [{ id: 'GHSA-1' }], next_page_token: 'next' }, {}] }
            : { results: [{ vulns: [{ id: 'MAL-2025-9' }] }] },
      };
    };

    const found = await findMalicious([pkg('paged'), pkg('other')], { fetch });

    expect(asked).toHaveLength(2);
    expect((asked[1] as { queries: unknown[] }).queries).toEqual([
      {
        package: { name: 'paged', ecosystem: 'npm' },
        version: '1.0.0',
        page_token: 'next',
      },
    ]);
    expect(found).toEqual([{ name: 'paged', version: '1.0.0', ids: ['MAL-2025-9'] }]);
  });

  it('asks nothing when there is nothing to ask', async () => {
    const { fetch, calls } = feed({});
    expect(await findMalicious([], { fetch })).toEqual([]);
    expect(calls).toHaveLength(0);
  });

  it('keeps a finding whose summary cannot be fetched', async () => {
    const fetch: Fetch = async (url) => {
      if (url.endsWith('/v1/querybatch')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ results: [{ vulns: [{ id: 'MAL-2025-1' }] }] }),
        };
      }
      throw new Error('socket hang up');
    };
    expect(await findMalicious([pkg('evil')], { fetch })).toEqual([
      { name: 'evil', version: '1.0.0', ids: ['MAL-2025-1'] },
    ]);
  });

  it('prints an advisory’s summary as one plain line', async () => {
    const { fetch } = feed(
      { 'evil@1.0.0': ['MAL-2025-1'] },
      { 'MAL-2025-1': `\u001b[2Jclear\nyour screen ${'x'.repeat(400)}` },
    );
    const [hit] = await findMalicious([pkg('evil')], { fetch });

    expect(hit?.summary).not.toContain('\u001b');
    expect(hit?.summary).not.toContain('\n');
    expect(hit?.summary?.length).toBeLessThanOrEqual(160);
  });

  it.each([
    ['is unreachable', async () => Promise.reject(new Error('ENOTFOUND'))],
    [
      'answers an error',
      async () => ({ ok: false, status: 503, json: async () => ({}) }),
    ],
    [
      'answers something that is not JSON',
      async () => ({
        ok: true,
        status: 200,
        json: async () => Promise.reject(new SyntaxError('Unexpected token')),
      }),
    ],
    [
      'answers for a different number of queries',
      async () => ({
        ok: true,
        status: 200,
        json: async () => ({ results: [] }),
      }),
    ],
    [
      'answers null for a package',
      async () => ({ ok: true, status: 200, json: async () => ({ results: [null] }) }),
    ],
    [
      'answers vulns that are not a list',
      async () => ({
        ok: true,
        status: 200,
        json: async () => ({ results: [{ vulns: { id: 'MAL-2099-1' } }] }),
      }),
    ],
    [
      'answers an advisory with no id',
      async () => ({
        ok: true,
        status: 200,
        json: async () => ({ results: [{ vulns: [{ modified: 'x' }] }] }),
      }),
    ],
    [
      'never stops handing out another page',
      async () => ({
        ok: true,
        status: 200,
        json: async () => ({ results: [{ vulns: [], next_page_token: 'again' }] }),
      }),
    ],
  ])('throws rather than calling it clean when the feed %s', async (_what, respond) => {
    await expect(
      findMalicious([pkg('anything')], { fetch: respond as unknown as Fetch }),
    ).rejects.toBeInstanceOf(AdvisoryFeedError);
  });
});
