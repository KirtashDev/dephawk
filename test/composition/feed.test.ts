import { describe, expect, it } from 'vitest';
import type { Registry } from '../../src/adapters/registry/npm-registry.js';
import type { Detonation } from '../../src/composition/detonate.js';
import { feedCommand, formatRecord, type FeedDeps } from '../../src/composition/feed.js';
import type { DetonationVerdict, FeedRecord } from '../../src/domain/detonation.js';
import { RegistryFeedError, type ChangeBatch } from '../../src/domain/registry-feed.js';

const NOW = Date.parse('2026-12-23T12:00:00Z');

function record(name: string, verdict: DetonationVerdict): FeedRecord {
  return {
    package: name.replace(/@[^@]+$/, ''),
    version: name.includes('@', 1) ? name.slice(name.lastIndexOf('@') + 1) : null,
    verdict,
    findings:
      verdict === 'malicious'
        ? [
            {
              rule: 'credential-exfiltration',
              weight: 'malicious',
              phase: 'install',
              package: 'evil',
              evidence: 'read ~/.ssh/id_ed25519, then reached collector.invalid:443',
            },
          ]
        : [],
    lifecycle: {},
    network: { reached: [], refused: [] },
    phases: {
      install: { ran: true, exitCode: verdict === 'unknown' ? 1 : 0, timedOut: false },
      import: { ran: verdict !== 'unknown', exitCode: 0, timedOut: false },
    },
    detonatedAt: '2026-12-23T12:00:00.000Z',
    tool: 'test',
    platform: 'test',
  };
}

const packument = (name: string, version: string, published: string, scripts = {}) => ({
  name,
  time: { created: '2020-01-01T00:00:00Z', [version]: published },
  versions: { [version]: { scripts } },
});

interface World {
  verdicts?: Record<string, DetonationVerdict | 'broken'>;
  changes?: ChangeBatch;
  packuments?: Record<string, unknown>;
}

function world(setup: World = {}) {
  const out: string[] = [];
  const err: string[] = [];
  const appended: [string, string][] = [];
  const detonated: [string, unknown][] = [];
  const asked: string[] = [];
  const registry: Registry = {
    head: () => Promise.resolve(0),
    recent: (limit) => {
      asked.push(`recent ${String(limit)}`);
      return Promise.resolve(setup.changes ?? { changes: [], lastSeq: null });
    },
    since: (seq, limit) => {
      asked.push(`since ${String(seq)} ${String(limit)}`);
      return setup.changes === undefined
        ? Promise.reject(new RegistryFeedError('the registry answered 503'))
        : Promise.resolve(setup.changes);
    },
    packument: (name) => {
      asked.push(`packument ${name}`);
      const found = setup.packuments?.[name];
      return found instanceof Error
        ? Promise.reject(found)
        : Promise.resolve(found ?? null);
    },
  };
  const deps: FeedDeps = {
    detonate: (spec, options): Promise<Detonation> => {
      detonated.push([spec, options]);
      const verdict = setup.verdicts?.[spec] ?? 'quiet';
      return Promise.resolve(
        verdict === 'broken'
          ? { ok: false, reason: 'bwrap cannot make a sandbox here' }
          : { ok: true, record: record(spec, verdict) },
      );
    },
    registry,
    now: () => NOW,
    out: (text) => out.push(text),
    err: (text) => err.push(text),
    append: (path, line) => appended.push([path, line]),
  };
  return { deps, out, err, appended, detonated, asked };
}

describe('feedCommand — packages named', () => {
  it('detonates a local package without being told the machine is disposable', async () => {
    const { deps, out, err, detonated } = world();
    expect(await feedCommand(['./pkg', '/abs/other.tgz'], deps)).toBe(0);
    expect(detonated.map(([spec]) => spec)).toEqual(['./pkg', '/abs/other.tgz']);
    expect(out.join('')).toMatch(/^quiet {7}\.\/pkg\n/);
    expect(err.join('')).toBe(
      'dephawk feed: 2 detonated — 0 malicious, 0 suspicious, 2 quiet, 0 unknown\n',
    );
  });

  it('a name is the registry’s: refused without --disposable, and nothing runs', async () => {
    const { deps, err, detonated } = world();
    expect(await feedCommand(['./mine', 'left-pad-ng@1.0.0'], deps)).toBe(1);
    expect(detonated).toEqual([]);
    expect(err.join('')).toMatch(/thrown away afterwards/);
  });

  it('exits 2 when anything was malicious, and writes each record once', async () => {
    const { deps, out, appended } = world({
      verdicts: { 'evil@1.0.0': 'malicious', 'odd@2.0.0': 'unknown' },
    });
    const code = await feedCommand(
      ['evil@1.0.0', 'odd@2.0.0', '--disposable', '--json', '--out', 'feed.jsonl'],
      deps,
    );
    expect(code).toBe(2);
    expect(out).toHaveLength(2);
    expect(appended.map(([path]) => path)).toEqual(['feed.jsonl', 'feed.jsonl']);
    expect(appended.map(([, line]) => line)).toEqual(out);
    expect((JSON.parse(out[0] ?? '{}') as FeedRecord).verdict).toBe('malicious');
  });

  it('passes the timeout on, in milliseconds', async () => {
    const { deps, detonated } = world();
    await feedCommand(['./pkg', '--timeout', '30'], deps);
    expect(detonated).toEqual([['./pkg', { installTimeoutMs: 30_000 }]]);
  });

  it('stops when the sandbox cannot be made: nothing after would fare better', async () => {
    const { deps, err, detonated } = world({ verdicts: { './a': 'broken' } });
    expect(await feedCommand(['./a', './b'], deps)).toBe(1);
    expect(detonated).toHaveLength(1);
    expect(err.join('')).toBe('dephawk feed: bwrap cannot make a sandbox here\n');
  });

  it.each([
    [[], /nothing to detonate/],
    [['--recent'], /--recent needs a value/],
    [['--recent', '0'], /--recent needs a number, 1 or more/],
    [['--recent', '3', '--since', '4'], /give one/],
    [['./x', '--since', '4'], /not both/],
    [['./x', '--list'], /--list is for reading the registry/],
    [['./x', '--nope'], /unknown option --nope/],
  ])('refuses %j', async (argv, message) => {
    const { deps, err, detonated } = world();
    expect(await feedCommand(argv, deps)).toBe(1);
    expect(err.join('')).toMatch(message);
    expect(detonated).toEqual([]);
  });

  it('--help prints the usage and does nothing', async () => {
    const { deps, out, detonated } = world();
    expect(await feedCommand(['--help'], deps)).toBe(0);
    expect(out.join('')).toMatch(/^usage: dephawk feed/);
    expect(detonated).toEqual([]);
  });
});

describe('feedCommand — reading the registry', () => {
  const changes: ChangeBatch = {
    changes: [
      { seq: 10, name: 'old-thing', deleted: false },
      { seq: 11, name: 'fresh-one', deleted: false },
      { seq: 12, name: 'gone', deleted: true },
      { seq: 13, name: 'fresh-one', deleted: false },
      { seq: 14, name: '@s/fresh-two', deleted: false },
      { seq: 15, name: 'too-big', deleted: false },
    ],
    lastSeq: 15,
  };
  const packuments = {
    'old-thing': packument('old-thing', '1.0.0', '2024-01-01T00:00:00Z'),
    'fresh-one': packument('fresh-one', '2.1.0', '2026-12-23T11:00:00Z'),
    '@s/fresh-two': packument('@s/fresh-two', '0.0.1', '2026-12-23T11:30:00Z', {
      postinstall: 'node x.js',
    }),
    'too-big': new RegistryFeedError('too-big is 90 MB, more than is read'),
  };

  it('is refused without --disposable', async () => {
    const { deps, asked } = world({ changes, packuments });
    expect(await feedCommand(['--recent', '50'], deps)).toBe(1);
    expect(asked).toEqual([]);
  });

  it('detonates what was published lately, once each, and says where to go on from', async () => {
    const { deps, out, err, detonated, asked } = world({
      changes,
      packuments,
      verdicts: { '@s/fresh-two@0.0.1': 'suspicious' },
    });
    const code = await feedCommand(['--since', '9', '--disposable', '--json'], deps);
    expect(code).toBe(0);
    expect(asked[0]).toBe('since 9 1000');
    expect(detonated.map(([spec]) => spec)).toEqual([
      'fresh-one@2.1.0',
      '@s/fresh-two@0.0.1',
    ]);
    const records = out.map((line) => JSON.parse(line) as FeedRecord);
    expect(records[0]).toMatchObject({ seq: 13, published: '2026-12-23T11:00:00.000Z' });
    expect(records[1]).toMatchObject({ seq: 14, verdict: 'suspicious' });
    expect(err).toEqual([
      'dephawk feed: too-big is 90 MB, more than is read — passed over\n',
      'dephawk feed: 4 packages changed, 1 with nothing new in the last 24 h\n',
      'dephawk feed: 2 detonated — 0 malicious, 1 suspicious, 1 quiet, 0 unknown. Next: --since 15\n',
    ]);
  });

  it('stops at --max, and goes on from where it stopped', async () => {
    const { deps, err, detonated } = world({ changes, packuments });
    await feedCommand(['--recent', '50', '--max', '1', '--disposable'], deps);
    expect(detonated.map(([spec]) => spec)).toEqual(['fresh-one@2.1.0']);
    expect(err.at(-1)).toMatch(/1 detonated .* Next: --since 13\n$/);
  });

  it('--window narrows what counts as lately', async () => {
    const { deps, detonated } = world({ changes, packuments });
    await feedCommand(['--recent', '50', '--window', '0.75', '--disposable'], deps);
    expect(detonated.map(([spec]) => spec)).toEqual(['@s/fresh-two@0.0.1']);
  });

  it('--list names what would be detonated, and runs nothing — disposable or not', async () => {
    const { deps, out, err, detonated } = world({ changes, packuments });
    expect(await feedCommand(['--recent', '50', '--list'], deps)).toBe(0);
    expect(detonated).toEqual([]);
    expect(out).toEqual([
      'fresh-one@2.1.0  2026-12-23T11:00:00.000Z  first release\n',
      '@s/fresh-two@0.0.1  2026-12-23T11:30:00.000Z  first release  runs postinstall\n',
    ]);
    expect(err.at(-1)).toBe('dephawk feed: 2 listed, none run. Next: --since 15\n');
  });

  it('a registry that does not answer is said, and is exit 1', async () => {
    const { deps, err } = world();
    expect(await feedCommand(['--since', '3', '--list'], deps)).toBe(1);
    expect(err).toEqual(['dephawk feed: the registry answered 503\n']);
  });

  it('nothing changed is not an error', async () => {
    const { deps, err } = world({ changes: { changes: [], lastSeq: null } });
    expect(await feedCommand(['--since', '3', '--disposable'], deps)).toBe(0);
    expect(err.at(-1)).toMatch(/0 detonated .* Next: --since 3\n$/);
  });
});

describe('formatRecord', () => {
  it('a verdict, and under it what it rests on', () => {
    expect(formatRecord(record('evil@1.0.0', 'malicious'))).toBe(
      'MALICIOUS   evil@1.0.0\n' +
        '    malicious  install credential-exfiltration  [evil]\n' +
        '               read ~/.ssh/id_ed25519, then reached collector.invalid:443\n',
    );
  });

  it('in colour when a terminal is reading, and the same text under it', () => {
    const styled = formatRecord(record('evil@1.0.0', 'malicious'), (name, text) =>
      name === 'red' ? `<red>${text}</red>` : text,
    );
    expect(styled).toMatch(/^<red>MALICIOUS <\/red> {2}evil@1\.0\.0\n/);
    expect(styled.replace(/<\/?red>/g, '')).toBe(
      formatRecord(record('evil@1.0.0', 'malicious')),
    );
  });

  it('says why nothing can be said', () => {
    expect(formatRecord(record('odd', 'unknown'))).toBe(
      'unknown     odd\n    the install ended with code 1: nothing can be said\n',
    );
  });
});
