import { describe, expect, it } from 'vitest';
import {
  createRegistry,
  type RegistryFetch,
} from '../../../src/adapters/registry/npm-registry.js';
import { RegistryFeedError } from '../../../src/domain/registry-feed.js';

function answering(
  routes: Record<
    string,
    { status?: number; body?: unknown; length?: number; bad?: boolean }
  >,
): { fetch: RegistryFetch; asked: string[]; sent: Record<string, string>[] } {
  const asked: string[] = [];
  const sent: Record<string, string>[] = [];
  const fetch: RegistryFetch = (url, init) => {
    asked.push(url);
    sent.push(init?.headers ?? {});
    const route = routes[url];
    if (route === undefined) {
      return Promise.reject(new Error('getaddrinfo ENOTFOUND'));
    }
    const status = route.status ?? 200;
    return Promise.resolve({
      ok: status >= 200 && status < 300,
      status,
      headers: {
        get: (name: string) =>
          name === 'content-length' && route.length !== undefined
            ? String(route.length)
            : null,
      },
      json: () =>
        route.bad === true
          ? Promise.reject(new SyntaxError('Unexpected token'))
          : Promise.resolve(route.body),
    });
  };
  return { fetch, asked, sent };
}

const base = {
  replicate: 'https://replicate.test/registry/',
  registry: 'https://registry.test',
};

describe('createRegistry', () => {
  it('reads where the registry is at', async () => {
    const { fetch } = answering({
      'https://replicate.test/registry/': { body: { update_seq: 41 } },
    });
    expect(await createRegistry({ ...base, fetch }).head()).toBe(41);
  });

  it('reads the most recent changes, oldest first', async () => {
    const { fetch, asked } = answering({
      'https://replicate.test/registry/_changes?descending=true&limit=2': {
        body: {
          results: [
            { seq: 9, id: 'b' },
            { seq: 7, id: 'a' },
          ],
          last_seq: 7,
        },
      },
    });
    const batch = await createRegistry({ ...base, fetch }).recent(2);
    expect(batch.changes.map((change) => change.name)).toEqual(['a', 'b']);
    expect(batch.lastSeq).toBe(9);
    expect(asked).toHaveLength(1);
  });

  it('reads on from a sequence number', async () => {
    const { fetch } = answering({
      'https://replicate.test/registry/_changes?since=9&limit=50': {
        body: { results: [{ seq: 11, id: 'c' }] },
      },
    });
    expect((await createRegistry({ ...base, fetch }).since(9, 50)).lastSeq).toBe(11);
  });

  it('keeps a limit to what the registry takes', async () => {
    const { fetch, asked } = answering({});
    const registry = createRegistry({ ...base, fetch });
    await registry.since(-3, 1e9).catch(() => undefined);
    await registry.recent(0.2).catch(() => undefined);
    expect(asked).toEqual([
      'https://replicate.test/registry/_changes?since=0&limit=10000',
      'https://replicate.test/registry/_changes?descending=true&limit=1',
    ]);
  });

  it('asks for a scoped package as one path segment, and says only what it is', async () => {
    const { fetch, asked, sent } = answering({
      'https://registry.test/@s%2Fpkg': { body: { name: '@s/pkg' } },
    });
    expect(await createRegistry({ ...base, fetch }).packument('@s/pkg')).toEqual({
      name: '@s/pkg',
    });
    expect(asked).toEqual(['https://registry.test/@s%2Fpkg']);
    expect(sent[0]).toEqual({ accept: 'application/json', 'user-agent': 'dephawk' });
  });

  it('no such package is null, not an error', async () => {
    const { fetch } = answering({ 'https://registry.test/gone': { status: 404 } });
    expect(await createRegistry({ ...base, fetch }).packument('gone')).toBeNull();
  });

  it('does not download a document that is too large', async () => {
    const { fetch } = answering({
      'https://registry.test/huge': { body: {}, length: 90 * 1024 * 1024 },
    });
    await expect(createRegistry({ ...base, fetch }).packument('huge')).rejects.toThrow(
      /huge is 90 MB/,
    );
  });

  it.each([
    [{ status: 503 }, /answered 503/],
    [{ bad: true }, /did not answer in JSON/],
    [{ body: { results: 'x' } }, /shape this version does not know/],
  ])('says what went wrong: %j', async (route, message) => {
    const { fetch } = answering({
      'https://replicate.test/registry/_changes?since=1&limit=5': route,
    });
    const reading = createRegistry({ ...base, fetch }).since(1, 5);
    await expect(reading).rejects.toThrow(RegistryFeedError);
    await expect(reading).rejects.toThrow(message);
  });

  it('a registry that cannot be reached is an error with its reason', async () => {
    const { fetch } = answering({});
    await expect(createRegistry({ ...base, fetch }).head()).rejects.toThrow(
      /could not be read \(getaddrinfo ENOTFOUND\)/,
    );
  });
});
