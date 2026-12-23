import type { InterceptorHealth } from '../../application/ports.js';

/** Which runtime a health report describes. */
export interface DoctorRuntime {
  readonly name: string;
  readonly version: string;
  readonly platform: string;
}

/** The machine-readable form of `dephawk doctor --json`. */
export interface DoctorReport {
  readonly runtime: DoctorRuntime;
  readonly interceptors: readonly InterceptorHealth[];
  readonly totals: {
    readonly interceptors: number;
    readonly failed: number;
    readonly installed: number;
    readonly absent: number;
    readonly displaced: number;
  };
}

function count(entry: InterceptorHealth, state: string): number {
  return entry.surfaces.filter((surface) => surface.state === state).length;
}

/** Reduce a health check to the report `dephawk doctor` prints. */
export function buildDoctorReport(
  health: readonly InterceptorHealth[],
  runtime: DoctorRuntime,
): DoctorReport {
  const sum = (state: string): number =>
    health.reduce((total, entry) => total + count(entry, state), 0);
  return {
    runtime,
    interceptors: health,
    totals: {
      interceptors: health.length,
      failed: health.filter((entry) => !entry.installed).length,
      installed: sum('installed'),
      absent: sum('absent'),
      displaced: sum('displaced'),
    },
  };
}

/**
 * The human-readable health check: one row per interceptor, then what this
 * runtime does not have. Plain text, no colour — it is meant to be pasted into
 * an issue.
 */
export function formatDoctorReport(report: DoctorReport): string {
  const { runtime, interceptors, totals } = report;
  const width = Math.max(11, ...interceptors.map((entry) => entry.name.length));
  const lines = [
    `🦅 dephawk doctor — ${runtime.name} ${runtime.version} (${runtime.platform})`,
    '',
    `  ${'interceptor'.padEnd(width)}  hooks  absent  displaced`,
  ];
  for (const entry of interceptors) {
    if (!entry.installed) {
      lines.push(
        `  ${entry.name.padEnd(width)}  FAILED — ${entry.error ?? 'unknown error'}`,
      );
      continue;
    }
    lines.push(
      `  ${entry.name.padEnd(width)}  ${String(count(entry, 'installed')).padStart(5)}  ` +
        `${String(count(entry, 'absent')).padStart(6)}  ` +
        `${String(count(entry, 'displaced')).padStart(9)}`,
    );
  }
  lines.push(
    '',
    `  ${totals.interceptors} interceptors, ${totals.installed} hooks in place, ` +
      `${totals.failed} failed to install`,
  );

  const absent = interceptors.flatMap((entry) =>
    entry.surfaces.filter((s) => s.state === 'absent').map((s) => s.id),
  );
  if (absent.length > 0) {
    lines.push('', '  Not present on this runtime (nothing to hook):');
    for (const id of absent) {
      lines.push(`    ${id}`);
    }
  }
  const displaced = interceptors.flatMap((entry) =>
    entry.surfaces.filter((s) => s.state === 'displaced').map((s) => s.id),
  );
  if (displaced.length > 0) {
    lines.push('', '  Replaced by something else since install:');
    for (const id of displaced) {
      lines.push(`    ${id}`);
    }
  }
  lines.push(
    '',
    '  A hook count is what dephawk patches, not a promise about what it catches:',
    '  some interceptors guard with a proxy or an accessor, which is not counted here.',
    '',
  );
  return lines.join('\n');
}
