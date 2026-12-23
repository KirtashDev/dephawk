import type { DhEvent } from '../../domain/event.js';
import type { Origin } from '../../domain/origin.js';

export type Severity = 'critical' | 'notice' | 'normal';

/** Classify an event by how much attention it deserves. */
export function severityOf(event: DhEvent): Severity {
  if (!event.allowed) {
    return 'critical'; // a policy violation: blocked, or would be in enforce mode
  }
  if (event.sensitive) {
    return 'notice'; // touched something sensitive, but permitted
  }
  return 'normal';
}

/** A group of identical events, collapsed with a count. */
export interface Row {
  readonly severity: Severity;
  readonly package: string | null;
  readonly origin: Origin;
  /** For an unattributed row: the package whose load began the work. */
  readonly initiator: string | undefined;
  /** Dependencies that had no right to this and reached it through the package. */
  readonly borrowedBy: readonly string[] | undefined;
  /** For an unattributed row: the package the called function was handed to. */
  readonly handle: string | undefined;
  readonly capability: DhEvent['capability'];
  readonly detail: string;
  readonly blocked: boolean;
  /** Whether policy permitted it, independent of observe/enforce. */
  readonly allowed: boolean;
  /** Why policy refused, when it did. */
  readonly reason: string | undefined;
  /** The stack of the first event in the group — enough to point at a file. */
  readonly stack: readonly string[];
  count: number;
}

/**
 * What to print in the "who did this" column. The two nameless origins must not
 * read the same: `(your code)` is a statement that the call was yours, while
 * `(unattributed)` says dephawk could not tell — and, unlike your code, it was
 * held to the default policy.
 */
export function displayPackage(
  row: Pick<Row, 'package' | 'origin'> & {
    readonly initiator?: string | undefined;
    readonly borrowedBy?: readonly string[] | undefined;
    readonly handle?: string | undefined;
  },
): string {
  // The package that was asked, then whoever reached through it: `execa ← left-pad`.
  const reached =
    row.borrowedBy === undefined || row.borrowedBy.length === 0
      ? ''
      : ` ← ${row.borrowedBy.join(', ')}`;
  if (row.package !== null) {
    return `${row.package}${reached}`;
  }
  if (row.origin === 'application') {
    return '(your code)';
  }
  // Still nobody's — but the function called was handed to this package, or
  // the work began while this one was loading. The first is the better lead.
  if (row.handle !== undefined && row.handle !== '(unattributed)') {
    return `(unattributed · handed to ${row.handle})`;
  }
  return row.initiator === undefined
    ? `(unattributed)${reached}`
    : `(unattributed · began in ${row.initiator})`;
}

const ORDER: Record<Severity, number> = { critical: 0, notice: 1, normal: 2 };

/** Collapse identical events into counted rows, most-severe first. */
export function aggregate(events: readonly DhEvent[]): Row[] {
  const byKey = new Map<string, Row>();
  for (const event of events) {
    const severity = severityOf(event);
    const key = `${severity}|${event.package ?? ''}|${event.initiator ?? ''}|${event.handle ?? ''}|${(event.borrowedBy ?? []).join(',')}|${event.origin}|${event.capability}|${event.detail}|${event.blocked}`;
    const existing = byKey.get(key);
    if (existing) {
      existing.count += 1;
    } else {
      byKey.set(key, {
        severity,
        package: event.package,
        origin: event.origin,
        initiator: event.initiator,
        borrowedBy: event.borrowedBy,
        handle: event.handle,
        capability: event.capability,
        detail: event.detail,
        blocked: event.blocked,
        allowed: event.allowed,
        reason: event.reason,
        stack: event.stack,
        count: 1,
      });
    }
  }
  return [...byKey.values()].sort((a, b) => ORDER[a.severity] - ORDER[b.severity]);
}

/** Common summary counts derived from aggregated rows. */
export interface ReportSummary {
  readonly rows: readonly Row[];
  readonly flagged: readonly Row[];
  readonly criticalCount: number;
  readonly noticeCount: number;
  readonly normalCount: number;
  readonly blockedCount: number;
  /**
   * Distinct **dependencies** with a flagged row — `(unattributed)` counts,
   * `(your code)` does not. dephawk watches dependencies, so calling the user a
   * culprit for reading their own `.env` was both wrong and the loudest number
   * in the report.
   */
  readonly culprits: number;
}

export function summarize(events: readonly DhEvent[]): ReportSummary {
  const rows = aggregate(events);
  const flagged = rows.filter((r) => r.severity !== 'normal');
  const sumWhere = (predicate: (r: Row) => boolean): number =>
    rows.filter(predicate).reduce((n, r) => n + r.count, 0);

  return {
    rows,
    flagged,
    criticalCount: sumWhere((r) => r.severity === 'critical'),
    noticeCount: sumWhere((r) => r.severity === 'notice'),
    normalCount: sumWhere((r) => r.severity === 'normal'),
    blockedCount: sumWhere((r) => r.blocked),
    culprits: new Set(
      flagged.filter((r) => r.origin !== 'application').map(displayPackage),
    ).size,
  };
}
