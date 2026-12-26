import { describe, it, expect } from 'vitest';
import { renderConfig } from '../../src/adapters/config/render-config.js';
import { normalizePolicy } from '../../src/adapters/config/normalize-policy.js';
import type { PolicyDraft } from '../../src/domain/policy-draft.js';

const draft: PolicyDraft = {
  policy: {
    mode: 'observe',
    default: { net: { connect: [] }, spawn: false, env: false },
    packages: {
      '@sentry/node': { net: { connect: ['ingest.sentry.io'] }, env: ['SENTRY_DSN'] },
      sharp: { native: true },
      tool: { fs: { read: ['~/.npmrc'], write: ['/var/log/app/'] }, spawn: true },
    },
  },
  notes: [
    {
      package: '@sentry/node',
      observations: ['connected to ingest.sentry.io'],
      needsReview: [],
    },
    {
      package: 'sharp',
      observations: ['loaded a native addon'],
      needsReview: ['process.native'],
    },
    {
      package: 'tool',
      observations: ['spawned convert'],
      needsReview: ['process.spawn'],
    },
  ],
  unattributed: ['fs.read ~/.ssh/id_rsa'],
};

describe('renderConfig', () => {
  const source = renderConfig(draft);

  it('says up front that it granted what happened, not what is safe', () => {
    expect(source).toContain('because it HAPPENED');
    expect(source).toContain('Read it before you trust it');
  });

  it('lists the open-ended grants where a reviewer will see them', () => {
    expect(source).toContain('sharp: process.native');
    expect(source).toContain('tool: process.spawn');
    // A bounded host allowlist is not in that list.
    expect(source).not.toContain('@sentry/node: ');
  });

  it('reports what it refused to grant, and why it refused', () => {
    expect(source).toContain('could not attribute');
    expect(source).toContain('fs.read ~/.ssh/id_rsa');
  });

  it('annotates each package with what it was seen doing', () => {
    expect(source).toContain('// connected to ingest.sentry.io');
    expect(source).toContain('// spawned convert');
  });

  it('quotes a scoped package name and leaves a plain one bare', () => {
    expect(source).toContain("'@sentry/node': {");
    expect(source).toContain('sharp: {');
  });

  it('round-trips: what it writes is what the loader reads back', async () => {
    // The file is JavaScript, so evaluate it the way the loader would.
    const module = (await import(
      `data:text/javascript,${encodeURIComponent(source)}`
    )) as { default: unknown };

    const parsed = normalizePolicy(module.default, { homeDir: '/home/alice' });

    expect(parsed.mode).toBe('observe');
    expect(parsed.default).toEqual({ net: { connect: [] }, spawn: false, env: false });
    expect(parsed.packages['@sentry/node']).toEqual({
      net: { connect: ['ingest.sentry.io'] },
      env: ['SENTRY_DSN'],
    });
    expect(parsed.packages['sharp']).toEqual({ native: true });
    // `~` is expanded on load, so the committed file stays portable.
    expect(parsed.packages['tool']?.fs?.read).toEqual(['/home/alice/.npmrc']);
    expect(parsed.packages['tool']?.fs?.write).toEqual(['/var/log/app/']);
  });

  it('renders a clean run as an empty but valid policy', async () => {
    const empty = renderConfig({
      policy: { mode: 'observe', default: {}, packages: {} },
      notes: [],
      unattributed: [],
    });
    expect(empty).toContain('Nothing needed a rule');

    const module = (await import(
      `data:text/javascript,${encodeURIComponent(empty)}`
    )) as { default: unknown };
    expect(normalizePolicy(module.default).packages).toEqual({});
  });

  it('escapes a quote in a value rather than producing broken source', async () => {
    const nasty = renderConfig({
      policy: {
        mode: 'observe',
        default: {},
        packages: { evil: { fs: { read: ["/tmp/it's here"] } } },
      },
      notes: [],
      unattributed: [],
    });

    const module = (await import(
      `data:text/javascript,${encodeURIComponent(nasty)}`
    )) as { default: unknown };
    expect(normalizePolicy(module.default).packages['evil']?.fs?.read).toEqual([
      "/tmp/it's here",
    ]);
  });

  it('renders flows so that loading the file gives the same policy back', async () => {
    const source = renderConfig({
      policy: {
        mode: 'observe',
        default: {},
        packages: {
          tool: {
            env: ['NPM_TOKEN'],
            flows: {
              'env:NPM_TOKEN': ['registry.npmjs.org'],
              "file:~/it's.key": [],
            },
          },
        },
      },
      notes: [],
      unattributed: [],
    });

    expect(source).toContain("flows: { 'env:NPM_TOKEN': ['registry.npmjs.org']");

    const module = (await import(
      `data:text/javascript,${encodeURIComponent(source)}`
    )) as { default: unknown };
    const flows = normalizePolicy(module.default, { homeDir: '/home/ci' }).packages[
      'tool'
    ]?.flows;
    expect({ ...flows }).toEqual({
      'env:NPM_TOKEN': ['registry.npmjs.org'],
      "file:/home/ci/it's.key": [],
    });
  });
});

describe('renderConfig — authority and via', () => {
  it('round-trips a drafted chain policy', async () => {
    const source = renderConfig({
      policy: {
        mode: 'observe',
        authority: 'chain',
        default: {},
        packages: { runner: { spawn: true, via: ['build-tool'] } },
      },
      notes: [],
      unattributed: [],
    });
    expect(source).toContain("authority: 'chain'");

    const module = (await import(
      `data:text/javascript,${encodeURIComponent(source)}`
    )) as { default: unknown };
    const parsed = normalizePolicy(module.default);
    expect(parsed.authority).toBe('chain');
    expect(parsed.packages['runner']).toEqual({ spawn: true, via: ['build-tool'] });
  });

  it('says nothing about authority when the policy does not', () => {
    const source = renderConfig({
      policy: { mode: 'observe', default: {}, packages: { a: { spawn: true } } },
      notes: [],
      unattributed: [],
    });
    expect(source).not.toContain('authority');
  });
});

describe('renderConfig — fs.executable', () => {
  it('writes the list back in a form the loader reads', () => {
    const source = renderConfig({
      policy: {
        mode: 'observe',
        default: {},
        packages: {
          playwright: { fs: { executable: ['~/.cache/ms-playwright/'] } },
        },
      },
      notes: [],
      unattributed: [],
    });
    expect(source).toMatch(
      /fs: \{ executable: \[\s*['"]~\/\.cache\/ms-playwright\/['"],?\s*\] \}/,
    );
  });
});
