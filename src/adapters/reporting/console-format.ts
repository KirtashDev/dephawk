import { CAPABILITY_META } from '../../domain/capability.js';
import type { DhEvent } from '../../domain/event.js';
import { parseFlow } from '../../domain/flow.js';
import type { Mode } from '../../domain/policy.js';
import {
  detectDnsTunnels,
  detectHostBeacons,
  detectExfilChains,
  detectTechnique,
  TECHNIQUE_GLOSS,
} from '../../domain/threat.js';
import { createStyler, type StyleName } from './ansi.js';
import { displayPackage, summarize, type Row, type Severity } from './report-model.js';

export { severityOf } from './report-model.js';
export type { Severity } from './report-model.js';

const ICON: Record<Severity, string> = {
  critical: '🚨',
  notice: '⚠️ ',
  normal: '✔️ ',
};

const COLOR: Record<Severity, StyleName> = {
  critical: 'red',
  notice: 'yellow',
  normal: 'green',
};

const MAX_DETAIL = 52;

export interface ConsoleFormatOptions {
  readonly color: boolean;
  /**
   * Active mode, when the caller knows it. Only used to decide whether
   * suggesting enforce mode makes sense.
   */
  readonly mode?: Mode;
}

/**
 * Render the terminal report as a string (pure — no I/O), so it can be tested
 * deterministically and reused by any writer.
 */
export function formatConsoleReport(
  events: readonly DhEvent[],
  options: ConsoleFormatOptions = { color: false },
): string {
  const style = createStyler(options.color);
  const title = style('bold', '🦅 dephawk report');

  if (events.length === 0) {
    return `${title} — no monitored activity recorded.\n`;
  }

  const { flagged, normalCount, blockedCount, culprits } = summarize(events);

  if (flagged.length === 0) {
    return `${title} — nothing sensitive touched. ${normalCount} calls seen.\n`;
  }

  const lines: string[] = [];
  lines.push(
    // `culprits` counts dependencies only, so it can be 0 while rows are
    // flagged: that is your own code, and saying "0 packages" would be a riddle.
    culprits === 0
      ? `${title} — nothing your dependencies did was sensitive; your own code touched something`
      : `${title} — ${style('bold', String(culprits))} package${culprits === 1 ? '' : 's'} touched something sensitive`,
  );
  lines.push('');

  const width = Math.min(
    28,
    Math.max(...flagged.map((row) => displayPackage(row).length)),
  );

  for (const row of flagged) {
    lines.push(formatRow(row, width, style));
    const technique = detectTechnique(row.capability, row.detail, row.origin);
    if (technique !== null) {
      lines.push(
        `      ${style('red', '⚑ known attack technique')} — ${TECHNIQUE_GLOSS[technique]}`,
      );
    }
  }

  const chains = detectExfilChains(events);
  if (chains.length > 0) {
    lines.push('');
    lines.push(
      `  ${style('red', '🚨 likely credential exfiltration')} — a dependency read a secret, then reached the network:`,
    );
    for (const chain of chains) {
      lines.push(
        `      ${style('bold', chain.package)}: read ${truncate(chain.secret, MAX_DETAIL)} → out to ${truncate(chain.sink, MAX_DETAIL)}`,
      );
    }
  }

  const tunnels = detectDnsTunnels(events);
  if (tunnels.length > 0) {
    lines.push('');
    lines.push(
      `  ${style('red', '🚨 likely DNS-tunnel exfiltration')} — a dependency queried a stream of encoded subdomains, which leaves no connection to see:`,
    );
    for (const tunnel of tunnels) {
      lines.push(
        `      ${style('bold', tunnel.package)}: ${tunnel.queries} encoded labels under ${truncate(tunnel.apex, MAX_DETAIL)}`,
      );
    }
  }

  const beacons = detectHostBeacons(events);
  if (beacons.length > 0) {
    lines.push('');
    lines.push(
      `  ${style('red', '🚨 host identity sent in a DNS name')} — a dependency put this machine’s hostname and user name in a name it looked up; whoever runs that domain reads them, with no connection made:`,
    );
    for (const beacon of beacons) {
      lines.push(
        `      ${style('bold', beacon.package)}: ${truncate(beacon.name, MAX_DETAIL)}`,
      );
    }
  }

  lines.push('');
  lines.push(
    `  ${style('green', '✔️ ')} ${normalCount} other call${normalCount === 1 ? '' : 's'} looked normal`,
  );
  lines.push('');

  if (blockedCount > 0) {
    lines.push(
      `  ${style('red', String(blockedCount))} call${blockedCount === 1 ? '' : 's'} blocked by policy.`,
    );
  } else if (options.mode !== 'enforce') {
    // Advice, not a status line: in enforce mode nothing was blocked because
    // policy permitted everything above, and telling someone already enforcing
    // to enforce read like dephawk had lost track of what it was doing.
    lines.push(
      `  Run in enforce mode to block these →  ${style('bold', 'DEPHAWK_MODE=enforce')}`,
    );
  }
  lines.push('');

  return `${lines.join('\n')}\n`;
}

function formatRow(
  row: Row,
  width: number,
  style: ReturnType<typeof createStyler>,
): string {
  const name = displayPackage(row).padEnd(width);
  const label = CAPABILITY_META[row.capability].label.padEnd(7);
  const detail =
    row.capability === 'data.egress'
      ? shortenFlow(row.detail, MAX_DETAIL)
      : truncate(row.detail, MAX_DETAIL);
  const suffix = row.count > 1 ? style('dim', ` (x${row.count})`) : '';
  const blocked = row.blocked ? ` ${style('red', '[blocked]')}` : '';
  return `  ${ICON[row.severity]}  ${style(COLOR[row.severity], name)}  →  ${style('cyan', label)} ${detail}${suffix}${blocked}`;
}

function truncate(text: string, max: number): string {
  return text.length <= max ? text : `${text.slice(0, max - 1)}…`;
}

/**
 * A flow too wide for the column loses the front of its source, never its
 * destination: `file:…/home/ci/.npmrc → evil.example:443`. Cut from the end
 * like everything else, a long path would hide the one thing the row is for.
 */
function shortenFlow(detail: string, max: number): string {
  if (detail.length <= max) {
    return detail;
  }
  const flow = parseFlow(detail);
  if (flow === null) {
    return truncate(detail, max);
  }
  const tail = ` → ${flow.destination}`;
  const kind = flow.source.slice(0, flow.source.indexOf(':') + 1);
  const room = max - tail.length - kind.length - 1;
  if (room < 8) {
    return truncate(detail, max);
  }
  return `${kind}…${flow.source.slice(flow.source.length - room)}${tail}`;
}
