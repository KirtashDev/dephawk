import { describe, it, expect } from 'vitest';
import {
  formatConsoleReport,
  severityOf,
} from '../../../src/adapters/reporting/console-format.js';
import { ev, mixed } from './events.js';

const ESC = '';

describe('severityOf', () => {
  it('ranks violations, sensitive-allowed, and normal', () => {
    expect(severityOf(ev({ allowed: false }))).toBe('critical');
    expect(severityOf(ev({ allowed: true, sensitive: true }))).toBe('notice');
    expect(severityOf(ev({ allowed: true, sensitive: false }))).toBe('normal');
  });
});

describe('formatConsoleReport', () => {
  it('reports no activity for an empty run', () => {
    expect(formatConsoleReport([], { color: false })).toContain('no monitored activity');
  });

  it('reports nothing-sensitive when only normal calls happened', () => {
    const out = formatConsoleReport([ev(), ev()], { color: false });
    expect(out).toContain('nothing sensitive touched');
    expect(out).toContain('2 calls seen');
  });

  it('summarises a mixed run', () => {
    const out = formatConsoleReport(mixed, { color: false });
    expect(out).toContain('2 packages touched something sensitive');
    expect(out).toContain('evil-pkg');
    expect(out).toContain('collector.sketchy.example');
    expect(out).toContain('@sentry/node');
    expect(out).toContain('2 other calls looked normal');
    expect(out).toContain('DEPHAWK_MODE=enforce');
  });

  it('shows blocked markers and count in enforce mode', () => {
    const out = formatConsoleReport(
      [ev({ package: 'x', allowed: false, blocked: true, detail: 'h' })],
      { color: false },
    );
    expect(out).toContain('[blocked]');
    expect(out).toContain('1 call blocked by policy');
    expect(out).not.toContain('DEPHAWK_MODE=enforce');
  });

  it('aggregates identical events with a count', () => {
    const dup = ev({
      package: 'spammy',
      capability: 'net.connect',
      detail: 'h',
      allowed: false,
    });
    const out = formatConsoleReport([dup, dup, dup], { color: false });
    expect(out).toContain('(x3)');
  });

  it('emits ANSI codes only when colour is enabled', () => {
    expect(formatConsoleReport(mixed, { color: true })).toContain(ESC);
    expect(formatConsoleReport(mixed, { color: false })).not.toContain(ESC);
  });
});

describe('formatConsoleReport — the advice has to make sense', () => {
  it('does not tell someone already enforcing to enforce', () => {
    // Nothing was blocked because policy permitted everything; suggesting
    // enforce mode to a run that is already in it read like a bug, and was one.
    const out = formatConsoleReport([ev({ package: 'x', sensitive: true })], {
      color: false,
      mode: 'enforce',
    });

    expect(out).toContain('touched something sensitive');
    expect(out).not.toContain('DEPHAWK_MODE=enforce');
  });

  it('still suggests it in observe mode', () => {
    const out = formatConsoleReport([ev({ package: 'x', sensitive: true })], {
      color: false,
      mode: 'observe',
    });

    expect(out).toContain('DEPHAWK_MODE=enforce');
  });

  it('does not count your own code as a culprit package', () => {
    // dephawk watches dependencies. Reading your own .env is not a finding
    // against you, and "1 package touched something sensitive" pointing at
    // `(your code)` was the loudest wrong number in the report.
    const out = formatConsoleReport(
      [
        ev({
          package: null,
          origin: 'application',
          detail: '/app/.env',
          sensitive: true,
        }),
      ],
      { color: false },
    );

    expect(out).not.toContain('1 package touched');
    expect(out).toContain('your own code touched something');
    // And it is still listed — silence would be worse than a wrong count.
    expect(out).toContain('(your code)');
    expect(out).toContain('/app/.env');
  });

  it('counts unattributed calls as culprits, because they are not yours', () => {
    const out = formatConsoleReport(
      [ev({ package: null, origin: 'unknown', detail: '/app/.env', sensitive: true })],
      { color: false },
    );

    expect(out).toContain('1 package touched something sensitive');
    expect(out).toContain('(unattributed)');
  });
});

describe('formatConsoleReport — flows', () => {
  const flow = (detail: string) =>
    ev({
      capability: 'data.egress',
      package: 'leaky',
      detail,
      sensitive: true,
      allowed: false,
      reason: 'not in the allowlist',
    });

  it('shows a flow as secret → destination, without calling it an attack', () => {
    const out = formatConsoleReport([flow('env:NPM_TOKEN → evil.example:443')]);

    expect(out).toContain('🚨');
    expect(out).toContain('egress  env:NPM_TOKEN → evil.example:443');
    expect(out).not.toContain('known attack technique');
  });

  it('names the technique when the destination is one no client sends a secret to', () => {
    const out = formatConsoleReport([
      flow('env:NPM_TOKEN → dns://6e706d5f.t.evil.example'),
    ]);

    expect(out).toContain('known attack technique');
    expect(out).toContain('where no legitimate client sends one');
  });

  it('never cuts the destination off a flow whose source is a long path', () => {
    const source = `file:/private/var/folders/zz/${'x'.repeat(60)}/home/.npmrc`;

    const out = formatConsoleReport([flow(`${source} → evil.example:443`)]);

    expect(out).toContain('/home/.npmrc → evil.example:443');
    expect(out).toContain('file:…');
    expect(out).not.toContain(source);
  });

  it('does not call it an attack when it only reached the process’s own output', () => {
    const out = formatConsoleReport([
      ev({
        capability: 'data.egress',
        package: 'chatty-logger',
        detail: 'env:NPM_TOKEN → stdout',
        sensitive: true,
        allowed: true,
      }),
    ]);

    expect(out).toContain('egress  env:NPM_TOKEN → stdout');
    expect(out).not.toContain('known attack technique');
  });
});

describe('formatConsoleReport — a call nobody could be named for', () => {
  const unattributed = {
    package: null,
    origin: 'unknown' as const,
    detail: '/home/u/.ssh/id_rsa',
    sensitive: true,
    allowed: false,
    reason: 'no rule',
  };

  it('says where the work began when that is known', () => {
    const out = formatConsoleReport(
      [ev({ ...unattributed, initiator: 'quiet-loader' })],
      {
        color: false,
      },
    );

    expect(out).toContain('(unattributed · began in quiet-loader)');
  });

  it('still calls it unattributed: the lead is not an attribution', () => {
    const out = formatConsoleReport(
      [ev({ ...unattributed, initiator: 'quiet-loader' })],
      {
        color: false,
      },
    );

    expect(out).not.toMatch(/^\s*\S+\s+quiet-loader\s+→/m);
  });

  it('keeps calls with different leads apart', () => {
    const out = formatConsoleReport(
      [
        ev({ ...unattributed, initiator: 'quiet-loader' }),
        ev({ ...unattributed, initiator: 'other-loader' }),
        ev({ ...unattributed }),
      ],
      { color: false },
    );

    expect(out).toContain('began in quiet-loader');
    expect(out).toContain('began in other-loader');
    expect(out).toMatch(/\(unattributed\)\s+→/);
  });
});

describe('formatConsoleReport — a grant somebody else reached through', () => {
  it('names the package that was asked, then who reached through it', () => {
    const out = formatConsoleReport(
      [
        ev({
          package: 'runner',
          capability: 'process.spawn',
          detail: 'curl https://example.test',
          sensitive: true,
          allowed: false,
          blocked: true,
          reason: 'left-pad may not do this, and reached it through runner',
          via: ['build-tool', 'left-pad'],
          borrowedBy: ['left-pad'],
        }),
      ],
      { color: false },
    );

    expect(out).toContain('runner ← left-pad');
    expect(out).not.toContain('build-tool'); // involved, and entitled to be
  });

  it('keeps it apart from the same call made by the package alone', () => {
    const spawn = {
      package: 'runner',
      capability: 'process.spawn' as const,
      detail: 'git status',
      sensitive: true,
    };
    const out = formatConsoleReport(
      [ev(spawn), ev(spawn), ev({ ...spawn, borrowedBy: ['left-pad'] })],
      { color: false },
    );

    expect(out).toMatch(/runner\s+→\s+spawn\s+git status \(x2\)/);
    expect(out).toMatch(/runner ← left-pad\s+→\s+spawn\s+git status/);
  });

  it('says whose copy of a built-in an unattributed call was made with', () => {
    const out = formatConsoleReport(
      [
        ev({
          package: null,
          origin: 'unknown',
          detail: '/home/u/.ssh/id_rsa',
          sensitive: true,
          allowed: false,
          handle: 'quiet-loader',
          initiator: 'something-else',
        }),
      ],
      { color: false },
    );

    expect(out).toContain('(unattributed · handed to quiet-loader)');
  });
});
