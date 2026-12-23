import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync, execSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';

const cliPath = resolve('dist/cli.js');

beforeAll(() => {
  if (!existsSync(cliPath)) {
    execSync('npm run build', { stdio: 'ignore' });
  }
}, 180_000);

const doctor = (...args: string[]) =>
  spawnSync(process.execPath, [cliPath, 'doctor', ...args], {
    encoding: 'utf8',
    env: { ...process.env, NO_COLOR: '1' },
  });

describe('e2e: dephawk doctor', () => {
  it('reports every interceptor installed on this runtime', () => {
    const result = doctor('--json');
    expect(result.status).toBe(0);

    const report = JSON.parse(result.stdout) as {
      runtime: { name: string };
      totals: { interceptors: number; failed: number; installed: number };
      interceptors: { name: string; installed: boolean; surfaces: { id: string }[] }[];
    };
    expect(report.runtime.name).toBe('node');
    expect(report.totals.failed).toBe(0);
    expect(report.totals.installed).toBeGreaterThan(100);
    expect(report.interceptors.every((entry) => entry.installed)).toBe(true);

    const fs = report.interceptors.find((entry) => entry.name === 'fs');
    expect(fs?.surfaces.map((s) => s.id)).toContain('node:fs.readFileSync');
  }, 60_000);

  it('prints a readable table by default', () => {
    const result = doctor();
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('dephawk doctor — node');
    expect(result.stdout).toContain('0 failed to install');
  }, 60_000);

  it('leaves the process it ran in unhooked afterwards', () => {
    // The report is printed after the monitor is stopped; a clean exit with no
    // dephawk report on stderr shows nothing stayed installed.
    const result = doctor();
    expect(result.stderr).not.toContain('dephawk report');
  }, 60_000);

  it('rejects a runtime it does not know', () => {
    const result = doctor('python');
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('usage: dephawk doctor');
  }, 60_000);
});
