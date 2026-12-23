import { describe, it, expect } from 'vitest';
import {
  buildDoctorReport,
  formatDoctorReport,
} from '../../../src/adapters/reporting/doctor-format.js';
import type { InterceptorHealth } from '../../../src/application/ports.js';

const runtime = { name: 'node', version: '22.0.0', platform: 'linux x64' };

const health: InterceptorHealth[] = [
  {
    name: 'fs',
    installed: true,
    surfaces: [
      { id: 'node:fs.readFileSync', state: 'installed' },
      { id: 'node:fs.glob', state: 'absent' },
      { id: 'node:fs.open', state: 'displaced' },
    ],
  },
  { name: 'sqlite', installed: false, error: 'No such built-in module', surfaces: [] },
];

describe('doctor report', () => {
  it('totals hooks by state and counts failed interceptors', () => {
    expect(buildDoctorReport(health, runtime).totals).toEqual({
      interceptors: 2,
      failed: 1,
      installed: 1,
      absent: 1,
      displaced: 1,
    });
  });

  it('names the runtime, the failure and what is missing', () => {
    const text = formatDoctorReport(buildDoctorReport(health, runtime));

    expect(text).toContain('node 22.0.0 (linux x64)');
    expect(text).toContain('FAILED — No such built-in module');
    expect(text).toContain('Not present on this runtime');
    expect(text).toContain('node:fs.glob');
    expect(text).toContain('Replaced by something else since install');
    expect(text).toContain('node:fs.open');
    expect(text).toContain('2 interceptors, 1 hooks in place, 1 failed to install');
  });

  it('leaves the gap sections out when there are no gaps', () => {
    const clean: InterceptorHealth[] = [
      {
        name: 'os',
        installed: true,
        surfaces: [{ id: 'node:os.hostname', state: 'installed' }],
      },
    ];
    const text = formatDoctorReport(buildDoctorReport(clean, runtime));

    expect(text).not.toContain('Not present');
    expect(text).not.toContain('Replaced by');
  });

  it('says a hook count is not a coverage promise', () => {
    expect(formatDoctorReport(buildDoctorReport([], runtime))).toContain(
      'not a promise about what it catches',
    );
  });
});
