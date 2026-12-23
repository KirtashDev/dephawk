import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

// The action pins the dephawk version from its own reference, and nothing else
// exercises that: the `action` job in CI passes `bin`, which skips the whole
// branch. So run the real `action/run.sh` with a fake `npx` on PATH — the script
// echoes the command line it is about to run, which is the resolved
// `dephawk@<spec>` we want to assert.
const runScript = resolve('action/run.sh');
const harness = join(tmpdir(), `dephawk-action-version-${process.pid}`);
const fakeBin = join(harness, 'bin');

// Windows has no bash to run the action body with.
const onPosix = process.platform !== 'win32';

beforeAll(() => {
  mkdirSync(fakeBin, { recursive: true });
  // Stands in for npx: never installs anything, always succeeds.
  const npx = join(fakeBin, 'npx');
  writeFileSync(npx, '#!/bin/sh\necho "fake-npx $*"\nexit 0\n');
  chmodSync(npx, 0o755);
});

afterAll(() => {
  rmSync(harness, { recursive: true, force: true });
});

/** Run the action's script against the fake `npx`, and return what it printed. */
function runAction(actionRef: string, extra: NodeJS.ProcessEnv = {}): string {
  const result = spawnSync('bash', [runScript], {
    encoding: 'utf8',
    env: {
      ...process.env,
      PATH: `${fakeBin}:${process.env['PATH'] ?? ''}`,
      GITHUB_ACTION_REF: actionRef,
      RUNNER_TEMP: harness,
      GITHUB_OUTPUT: join(harness, 'output.txt'),
      IN_SUBCOMMAND: 'run',
      IN_MODE: 'observe',
      IN_FAIL_ON: 'none',
      IN_COMMAND: 'true',
      IN_VERSION: '',
      IN_BIN: '',
      IN_CONFIG: '',
      IN_SARIF: '',
      IN_SUMMARY: 'false',
      ...extra,
    },
  });
  return `${result.stdout}${result.stderr}`;
}

/** The `dephawk@<spec>` the action would install for a given action reference. */
function resolveSpec(actionRef: string): string {
  const output = runAction(actionRef);
  const match = /dephawk@(\S+)/.exec(output);
  return match?.[1] ?? `NO MATCH (${output})`;
}

describe.skipIf(!onPosix)('e2e: the action pins dephawk from its own reference', () => {
  it('runs the exact release named by a full version tag', () => {
    expect(resolveSpec('v1.2.3')).toBe('1.2.3');
  });

  it('keeps a floating MAJOR tag inside that major', () => {
    // The regression this test exists for: `@v0` used to resolve to `latest`,
    // so the day 1.0 shipped every workflow pinned to `@v0` would have jumped
    // to 1.x — across exactly the boundary where the action's inputs may change.
    expect(resolveSpec('v0')).toBe('0');
    expect(resolveSpec('v1')).toBe('1');
  });

  it('keeps a floating MINOR tag inside that minor', () => {
    expect(resolveSpec('v0.6')).toBe('0.6');
  });

  it('falls back to latest for a reference that names no version', () => {
    // A branch or a SHA has nothing to pin to.
    expect(resolveSpec('main')).toBe('latest');
    expect(resolveSpec('0f1e2d3c4b5a')).toBe('latest');
    expect(resolveSpec('')).toBe('latest');
  });
});

describe.skipIf(!onPosix)('e2e: the action passes `harden` through', () => {
  const commandLine = (harden: string | undefined): string =>
    /^\+ .*$/m.exec(
      runAction('v1.2.3', harden === undefined ? {} : { IN_HARDEN: harden }),
    )?.[0] ?? '';

  it('adds nothing by default, or when the input is absent', () => {
    expect(commandLine(undefined)).not.toContain('--harden');
    expect(commandLine('false')).not.toContain('--harden');
    expect(commandLine('')).not.toContain('--harden');
  });

  it('turns `true` into --harden', () => {
    expect(commandLine('true')).toMatch(/ --harden( |$)/);
  });

  it('turns a list into the classes to keep', () => {
    expect(commandLine('spawn,native')).toContain('--harden-keep spawn,native');
  });
});

describe.skipIf(!onPosix)('e2e: the action passes `advisories` through', () => {
  const commandLine = (advisories: string | undefined): string =>
    /^\+ .*$/m.exec(
      runAction('v1.2.3', advisories === undefined ? {} : { IN_ADVISORIES: advisories }),
    )?.[0] ?? '';

  it('asks nobody anything by default', () => {
    expect(commandLine(undefined)).not.toContain('--advisories');
    expect(commandLine('false')).not.toContain('--advisories');
    expect(commandLine('')).not.toContain('--advisories');
  });

  it('turns `true` into --advisories, and `strict` into --advisories=strict', () => {
    expect(commandLine('true')).toMatch(/ --advisories( |$)/);
    expect(commandLine('strict')).toContain('--advisories=strict');
  });
});

describe.skipIf(!onPosix)('e2e: the action passes `sandbox` through', () => {
  const commandLine = (sandbox: string | undefined): string =>
    /^\+ .*$/m.exec(
      runAction('v1.2.3', sandbox === undefined ? {} : { IN_SANDBOX: sandbox }),
    )?.[0] ?? '';

  it('adds nothing by default', () => {
    expect(commandLine(undefined)).not.toContain('--sandbox');
    expect(commandLine('false')).not.toContain('--sandbox');
  });

  it('turns `true` into --sandbox, and a list into what to keep', () => {
    expect(commandLine('true')).toMatch(/ --sandbox( |$)/);
    expect(commandLine('network,writes')).toContain('--sandbox-keep network,writes');
  });

  it('passes the hosts the command may reach, and nothing when there are none', () => {
    const withHosts = /^\+ .*$/m.exec(
      runAction('v1.2.3', { IN_SANDBOX_CONNECT: 'api.example.test,*.cdn.example.test' }),
    )?.[0];

    expect(withHosts).toContain('--sandbox-connect api.example.test,*.cdn.example.test');
    expect(commandLine('true')).not.toContain('--sandbox-connect');
  });
});
