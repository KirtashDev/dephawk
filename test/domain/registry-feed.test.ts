import { describe, expect, it } from 'vitest';
import {
  freshVersion,
  isPackageName,
  packumentPath,
  parseChanges,
  parseHead,
  RegistryFeedError,
} from '../../src/domain/registry-feed.js';

describe('isPackageName', () => {
  it.each(['left-pad', '@scope/name', 'a', 'x.y_z-1', '@a1/b.c'])('%s', (name) => {
    expect(isPackageName(name)).toBe(true);
  });

  it.each([
    '',
    'Left-Pad',
    '../etc/passwd',
    '@scope',
    '@scope/',
    '@scope/a/b',
    'a b',
    'a?x=1',
    'a#b',
    '_design/app',
    '.hidden',
    'a%2Fb',
    'x'.repeat(215),
    7,
    null,
  ])('not %s', (name) => {
    expect(isPackageName(name)).toBe(false);
  });

  it('a scoped name is one path segment', () => {
    expect(packumentPath('@scope/name')).toBe('@scope%2Fname');
    expect(packumentPath('plain')).toBe('plain');
  });
});

describe('parseChanges', () => {
  it('reads rows, and where to start next', () => {
    expect(
      parseChanges({
        results: [
          { seq: 12, id: 'a', changes: [{ rev: '1-x' }] },
          { seq: 15, id: '@s/b', changes: [], deleted: true },
        ],
        last_seq: 15,
      }),
    ).toEqual({
      changes: [
        { seq: 12, name: 'a', deleted: false },
        { seq: 15, name: '@s/b', deleted: true },
      ],
      lastSeq: 15,
    });
  });

  it('takes the highest sequence number, whichever way the rows run', () => {
    expect(
      parseChanges({
        results: [
          { seq: 9, id: 'a' },
          { seq: 4, id: 'b' },
        ],
        last_seq: 4,
      }).lastSeq,
    ).toBe(9);
  });

  it('passes over what is not a package, and still moves on past it', () => {
    const batch = parseChanges({
      results: [
        { seq: 1, id: '_design/app' },
        { seq: 2, id: '../x' },
        { seq: 'three', id: 'c' },
        null,
        { seq: 4, id: 'ok' },
      ],
    });
    expect(batch.changes).toEqual([{ seq: 4, name: 'ok', deleted: false }]);
    expect(batch.lastSeq).toBe(4);
  });

  it('nothing changed is an answer', () => {
    expect(parseChanges({ results: [] })).toEqual({ changes: [], lastSeq: null });
  });

  it.each([null, [], 'x', {}, { results: 'no' }])('refuses %j', (body) => {
    expect(() => parseChanges(body)).toThrow(RegistryFeedError);
  });

  it('reads where the registry is at', () => {
    expect(parseHead({ db_name: 'registry', update_seq: 155045848 })).toBe(155045848);
    expect(() => parseHead({ update_seq: '7' })).toThrow(RegistryFeedError);
    expect(() => parseHead(null)).toThrow(RegistryFeedError);
  });
});

describe('freshVersion', () => {
  const now = Date.parse('2026-12-23T12:00:00Z');
  const hour = 3_600_000;
  const doc = (time: Record<string, unknown>, versions: Record<string, unknown>) => ({
    name: 'left-pad-ng',
    time: { created: '2020-01-01T00:00:00Z', modified: '2026-12-23T11:59:00Z', ...time },
    versions,
  });

  it('the newest version, when it is recent', () => {
    expect(
      freshVersion(
        doc(
          { '1.0.0': '2024-01-01T00:00:00Z', '1.0.1': '2026-12-23T11:30:00Z' },
          { '1.0.0': {}, '1.0.1': { scripts: { postinstall: 'node x.js', test: 't' } } },
        ),
        now,
        24 * hour,
      ),
    ).toEqual({
      name: 'left-pad-ng',
      version: '1.0.1',
      published: '2026-12-23T11:30:00.000Z',
      firstRelease: false,
      lifecycle: { postinstall: 'node x.js' },
    });
  });

  it('newest by time, not by number or tag', () => {
    const found = freshVersion(
      {
        ...doc(
          { '2.0.0': '2026-12-01T00:00:00Z', '1.9.9': '2026-12-23T11:00:00Z' },
          { '2.0.0': {}, '1.9.9': {} },
        ),
        'dist-tags': { latest: '2.0.0' },
      },
      now,
      24 * hour,
    );
    expect(found?.version).toBe('1.9.9');
  });

  it('says when it is the first release', () => {
    expect(
      freshVersion(doc({ '0.0.1': '2026-12-23T11:00:00Z' }, { '0.0.1': {} }), now, hour)
        ?.firstRelease,
    ).toBe(true);
  });

  it('nothing when the change was not a publish', () => {
    expect(
      freshVersion(doc({ '1.0.0': '2024-01-01T00:00:00Z' }, { '1.0.0': {} }), now, hour),
    ).toBeNull();
  });

  it('nothing when the version was taken down again', () => {
    expect(
      freshVersion(
        doc(
          { '1.0.0': '2024-01-01T00:00:00Z', '1.0.1': '2026-12-23T11:30:00Z' },
          {
            '1.0.0': {},
          },
        ),
        now,
        hour,
      ),
    ).toBeNull();
  });

  it('nothing for a publish dated in the future', () => {
    expect(
      freshVersion(doc({ '1.0.0': '2027-06-01T00:00:00Z' }, { '1.0.0': {} }), now, hour),
    ).toBeNull();
  });

  it.each([
    null,
    'x',
    { name: '../evil', time: {}, versions: {} },
    { name: 'ok' },
    { name: 'ok', time: [], versions: {} },
    { name: 'ok', time: { 'not-a-version': '2026-12-23T11:30:00Z' }, versions: {} },
    { name: 'ok', time: { '1.0.0': 'yesterday' }, versions: { '1.0.0': {} } },
  ])('nothing from %j', (packument) => {
    expect(freshVersion(packument, now, hour)).toBeNull();
  });
});
