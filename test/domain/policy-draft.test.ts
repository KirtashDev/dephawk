import { describe, it, expect } from 'vitest';
import { draftPolicy, programGrants } from '../../src/domain/policy-draft.js';
import { pathMatches } from '../../src/domain/path-glob.js';
import { createEvent, type DhEvent } from '../../src/domain/event.js';

function denied(partial: Partial<Parameters<typeof createEvent>[0]> = {}): DhEvent {
  return createEvent({
    capability: 'fs.read',
    package: 'pkg',
    origin: 'dependency',
    detail: '/home/alice/.npmrc',
    stack: [],
    sensitive: true,
    allowed: false,
    blocked: false,
    reason: 'not allowed',
    timestamp: 0,
    ...partial,
  });
}

const options = { homeDir: '/home/alice' };

describe('draftPolicy', () => {
  it('grants exactly the sensitive path that was read, under ~', () => {
    const draft = draftPolicy([denied()], options);
    expect(draft.policy.packages['pkg']).toEqual({ fs: { read: ['~/.npmrc'] } });
  });

  it('keeps the default bucket denying, so anything unseen stays refused', () => {
    const draft = draftPolicy([denied()], options);
    expect(draft.policy.default).toEqual({
      net: { connect: [] },
      spawn: false,
      env: false,
    });
    expect(draft.policy.mode).toBe('observe');
  });

  it('drafts nothing from calls policy already allowed', () => {
    const allowed = denied({ allowed: false });
    const fine = createEvent({
      capability: 'fs.read',
      package: 'pkg',
      origin: 'dependency',
      detail: '/app/index.js',
      stack: [],
      sensitive: false,
      allowed: true,
      blocked: false,
      timestamp: 0,
    });
    const draft = draftPolicy([allowed, fine], options);
    expect(draft.policy.packages['pkg']).toEqual({ fs: { read: ['~/.npmrc'] } });
  });

  it('turns a connection into a host allowlist entry, not a wildcard', () => {
    const draft = draftPolicy(
      [
        denied({
          capability: 'net.connect',
          detail: 'https://ingest.sentry.io/api/1/store',
          sensitive: false,
        }),
      ],
      options,
    );
    expect(draft.policy.packages['pkg']).toEqual({
      net: { connect: ['ingest.sentry.io'] },
    });
  });

  it('gates DNS behind the same host list as connecting', () => {
    const draft = draftPolicy(
      [
        denied({
          capability: 'net.resolve',
          detail: 'api.example.com',
          sensitive: false,
        }),
      ],
      options,
    );
    expect(draft.policy.packages['pkg']?.net?.connect).toEqual(['api.example.com']);
  });

  it('collects several capabilities for one package', () => {
    const draft = draftPolicy(
      [
        denied({ capability: 'env.read', detail: 'NPM_TOKEN' }),
        denied({ capability: 'fs.write', detail: '/home/alice/.npmrc' }),
        denied({ capability: 'process.spawn', detail: 'sh -c curl', sensitive: true }),
        denied({ capability: 'process.native', detail: '/x/a.node' }),
        denied({ capability: 'code.eval', detail: 'render()' }),
      ],
      options,
    );

    expect(draft.policy.packages['pkg']).toEqual({
      fs: { write: ['~/.npmrc'] },
      spawn: true,
      native: true,
      eval: true,
      env: ['NPM_TOKEN'],
    });
  });

  it('flags the open-ended grants for review, and nothing else', () => {
    const draft = draftPolicy(
      [
        denied({ capability: 'process.spawn', detail: 'sh' }),
        denied({ capability: 'code.eval', detail: 'x' }),
        denied({ capability: 'env.read', detail: 'NPM_TOKEN' }),
      ],
      options,
    );

    expect(draft.notes[0]?.needsReview).toEqual(['process.spawn', 'code.eval']);
  });

  it('records what it saw, so the draft can be reviewed', () => {
    const draft = draftPolicy(
      [denied({ capability: 'env.read', detail: 'NPM_TOKEN' })],
      options,
    );
    expect(draft.notes[0]?.observations).toEqual(['read the secret NPM_TOKEN']);
  });

  it('never grants what it could not attribute', () => {
    const draft = draftPolicy(
      [denied({ package: null, origin: 'unknown', detail: '/home/alice/.ssh/id_rsa' })],
      options,
    );

    expect(draft.policy.packages).toEqual({});
    expect(draft.unattributed).toEqual(['fs.read ~/.ssh/id_rsa']);
  });

  it('does not grant your own code anything either', () => {
    const draft = draftPolicy(
      [denied({ package: null, origin: 'application' })],
      options,
    );
    expect(draft.policy.packages).toEqual({});
  });

  it('deduplicates repeats and sorts, so the file is stable between runs', () => {
    const draft = draftPolicy(
      [
        denied({ package: 'b', detail: '/home/alice/.npmrc' }),
        denied({ package: 'a', capability: 'env.read', detail: 'Z_TOKEN' }),
        denied({ package: 'a', capability: 'env.read', detail: 'A_TOKEN' }),
        denied({ package: 'a', capability: 'env.read', detail: 'Z_TOKEN' }),
      ],
      options,
    );

    expect(Object.keys(draft.policy.packages)).toEqual(['a', 'b']);
    expect(draft.policy.packages['a']?.env).toEqual(['A_TOKEN', 'Z_TOKEN']);
  });

  it('drafts an empty policy from a clean run', () => {
    const draft = draftPolicy([], options);
    expect(draft.policy.packages).toEqual({});
    expect(draft.notes).toEqual([]);
    expect(draft.unattributed).toEqual([]);
  });

  it('leaves paths outside the home directory absolute', () => {
    const draft = draftPolicy([denied({ detail: '/etc/passwd' })], options);
    expect(draft.policy.packages['pkg']?.fs?.read).toEqual(['/etc/passwd']);
  });
});

describe('draftPolicy — flows', () => {
  const flow = (detail: string, pkg = 'pkg'): DhEvent =>
    denied({ capability: 'data.egress', package: pkg, detail });

  it('drafts where each secret was seen going, by host', () => {
    const draft = draftPolicy(
      [
        flow('env:NPM_TOKEN → registry.npmjs.org:443'),
        flow('env:NPM_TOKEN → registry.npmjs.org:443'),
        flow('env:NPM_TOKEN → mirror.example:8443'),
        flow('file:/home/alice/.npmrc → registry.npmjs.org:443'),
      ],
      options,
    );

    expect(draft.policy.packages['pkg']?.flows).toEqual({
      'env:NPM_TOKEN': ['mirror.example', 'registry.npmjs.org'],
      'file:~/.npmrc': ['registry.npmjs.org'],
    });
  });

  it('keeps a local destination by name and a DNS one by host', () => {
    const draft = draftPolicy(
      [flow('env:NPM_TOKEN → stdout'), flow('env:NPM_TOKEN → dns://x.example')],
      options,
    );

    expect(draft.policy.packages['pkg']?.flows).toEqual({
      'env:NPM_TOKEN': ['stdout', 'x.example'],
    });
  });

  it('marks every drafted flow for review, and says what was sent where', () => {
    const draft = draftPolicy([flow('env:NPM_TOKEN → registry.npmjs.org:443')], options);

    expect(draft.notes[0]?.needsReview).toEqual(['data.egress']);
    expect(draft.notes[0]?.observations).toEqual([
      'sent env:NPM_TOKEN to registry.npmjs.org',
    ]);
  });

  it('does not draft an unattributed flow into any rule', () => {
    const draft = draftPolicy(
      [
        denied({
          capability: 'data.egress',
          package: null,
          origin: 'unknown',
          detail: 'env:NPM_TOKEN → evil.example:443',
        }),
      ],
      options,
    );

    expect(draft.policy.packages).toEqual({});
    expect(draft.unattributed).toEqual(['data.egress env:NPM_TOKEN → evil.example:443']);
  });
});

describe('draftPolicy — who reached through a grant', () => {
  it('asks for everyone involved, and writes down who was', () => {
    const draft = draftPolicy(
      [
        denied({
          package: 'runner',
          capability: 'process.spawn',
          detail: 'git status',
          via: ['build-tool'],
        }),
        denied({
          package: 'runner',
          capability: 'process.spawn',
          detail: 'git log',
          via: ['build-tool', 'task-kit'],
        }),
      ],
      options,
    );

    expect(draft.policy.authority).toBe('chain');
    expect(draft.policy.packages['runner']).toEqual({
      spawn: true,
      via: ['build-tool', 'task-kit'],
    });
  });

  it('writes no `via` for a package nobody reached through', () => {
    const draft = draftPolicy([denied()], options);
    expect(draft.policy.packages['pkg']?.via).toBeUndefined();
  });

  it('never drafts a name for a handle nobody could be named for', () => {
    const draft = draftPolicy([denied({ via: ['(unattributed)', 'pkg'] })], options);
    expect(draft.policy.packages['pkg']?.via).toBeUndefined();
  });
});

describe('draftPolicy — a program left outside the project', () => {
  it('drafts the path under fs.executable, for review', () => {
    const draft = draftPolicy(
      [
        denied({
          capability: 'fs.executable',
          package: 'playwright',
          detail: '/home/alice/.cache/ms-playwright/chromium-1/chrome',
        }),
      ],
      options,
    );
    expect(draft.policy.packages['playwright']).toEqual({
      fs: { executable: ['~/.cache/ms-playwright/chromium-1/chrome'] },
    });
    const note = draft.notes.find((each) => each.package === 'playwright');
    expect(note?.needsReview).toContain('fs.executable');
    expect(note?.observations.join(' ')).toMatch(/executable, outside the project/);
  });

  // A downloaded program's path has its version in it, and a draft that grants
  // that path refuses the same package the day the browser is updated.
  const CHROME = '/home/alice/.cache/puppeteer/chrome/mac_arm-160.0.8195.19';
  const program = (detail: string) =>
    denied({ capability: 'fs.executable', package: 'browsers', detail });

  it('grants the directory whatever its version, once, for every file under it', () => {
    const draft = draftPolicy(
      [
        program(`${CHROME}/chrome-mac-arm64/Chrome.app/Contents/MacOS/Chrome`),
        program(`${CHROME}/chrome-mac-arm64/Chrome.app/Contents/Helpers/crashpad`),
        program(
          '/home/alice/.cache/puppeteer/chrome-headless-shell/mac_arm-160.0.8195.19/shell',
        ),
      ],
      options,
    );
    const granted = draft.policy.packages['browsers']?.fs?.executable ?? [];
    expect(granted).toEqual([
      '~/.cache/puppeteer/chrome-headless-shell/mac_arm-*',
      '~/.cache/puppeteer/chrome/mac_arm-*',
    ]);
    // What it is for: the next version, in the same place.
    expect(
      pathMatches('~/.cache/puppeteer/chrome/mac_arm-161.0.1.2/x/Chrome', granted[1]!),
    ).toBe(true);
    // …and nothing beside it.
    expect(pathMatches('~/.cache/puppeteer/firefox/x', granted[1]!)).toBe(false);
    expect(pathMatches('~/.cache/other/tool', granted[1]!)).toBe(false);
  });

  it('says beside the grant that it is wider than what was seen', () => {
    const draft = draftPolicy(
      [program(`${CHROME}/a/Chrome`), program(`${CHROME}/a/crashpad`)],
      options,
    );
    const said = draft.notes[0]?.observations.join('\n') ?? '';
    expect(said).toContain(
      'made 2 files executable under ~/.cache/puppeteer/chrome/mac_arm-*',
    );
    expect(said).toContain('saw 160.0.8195.19');
    expect(said).toContain('wider than what was seen');
  });

  it.each([
    [
      '~/Library/Caches/ms-playwright/chromium-1260/chrome-mac/Chromium',
      '~/Library/Caches/ms-playwright/chromium-*',
      '1260',
    ],
    [
      '~/Library/Caches/ms-playwright/chromium_headless_shell-1260/x/shell',
      '~/Library/Caches/ms-playwright/chromium_headless_shell-*',
      '1260',
    ],
    ['~/.nvm/versions/node/v22.4.0/bin/tool', '~/.nvm/versions/node/v*', '22.4.0'],
    ['~/.cache/app/1.2.3/bin/tool', '~/.cache/app/*', '1.2.3'],
    ['/opt/tool-2.0/bin/tool', '/opt/tool-*', '2.0'],
    ['~/.local/share/tool@3.1.0/bin/tool', '~/.local/share/tool@*', '3.1.0'],
  ])('%s → %s', (path, pattern, version) => {
    expect(programGrants(new Set([path]))).toEqual([
      { pattern, paths: [path], versions: [version] },
    ]);
  });

  it.each([
    // No version in any directory name.
    ['~/tool/bin/run'],
    ['~/.local/bin/chrome-mac-arm64/chrome'],
    ['~/.cache/app/linux_x86_64/tool'],
    ['~/.cache/app/win32/tool'],
    ['~/.cache/ms-playwright/chromium-1/chrome'],
    // A version in the file's own name: its directory is everybody's.
    ['~/.local/bin/tool-1.2.3'],
    // What would be left before the `*` does not say whose directory it is.
    ['~/.cache/1.2.3/tool'],
    ['/tmp/1.2.3/tool'],
    ['~/tool-1.2.3/bin/run'],
    ['~/1.2.3/run'],
  ])('%s is granted as itself', (path) => {
    expect(programGrants(new Set([path]))).toEqual([
      { pattern: path, paths: [path], versions: [] },
    ]);
  });

  it('writes the home directory as ~ inside a command line too', () => {
    const draft = draftPolicy(
      [
        denied({
          capability: 'process.spawn',
          detail: 'unzip -o /home/alice/.cache/x/a.zip -d /home/alice/.cache/x/out',
        }),
      ],
      options,
    );
    expect(draft.notes[0]?.observations).toEqual([
      'spawned unzip -o ~/.cache/x/a.zip -d ~/.cache/x/out',
    ]);
  });
});
