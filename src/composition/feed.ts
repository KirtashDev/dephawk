import type { Registry } from '../adapters/registry/npm-registry.js';
import { createStyler, type StyleName, type Styler } from '../adapters/reporting/ansi.js';
import type { DetonationVerdict, FeedRecord } from '../domain/detonation.js';
import {
  freshVersion,
  RegistryFeedError,
  type ChangeBatch,
  type FreshVersion,
} from '../domain/registry-feed.js';
import type { Detonation } from './detonate.js';
import { isLocalSpec } from './examine-package.js';

/**
 * `dephawk feed` — detonate packages and write down what they did.
 *
 * Given package specs, it detonates those. Given `--recent` or `--since`, it
 * reads what the npm registry says changed, keeps the versions published a
 * short while ago, and detonates each: a feed made from behaviour, with no
 * list of known-bad names behind it.
 *
 * EXPERIMENTAL. The output is one record per detonation, and its shape may
 * still change.
 */
export const FEED_USAGE = `usage: dephawk feed <package>[@version]... [options]
       dephawk feed --recent <n> | --since <seq>   [options]

  Detonates packages — installs and imports each inside the OS sandbox, with
  decoy credentials and no way out — and reports what each one did.

  --recent <n>      read the n most recent changes on the npm registry
  --since <seq>     read the changes after a registry sequence number
  --window <hours>  only versions published this recently (default 24)
  --max <n>         detonate at most n packages from the registry (default 20)
  --out <file>      append one JSON record per detonation to <file>
  --json            print the records as JSON lines instead of a summary
  --list            with --recent / --since: say which versions would be
                    detonated, and run nothing
  --timeout <s>     how long an install may take (default 180)
  --disposable      this machine is thrown away afterwards. Required to
                    detonate anything from the registry: loopback stays open
                    on macOS, and a process that detaches outlives the run.

  A local directory or tarball needs no --disposable: it is yours.
  Exit code 2 when any package was judged malicious.
`;

export interface FeedDeps {
  readonly detonate: (
    spec: string,
    options: { readonly installTimeoutMs?: number },
  ) => Promise<Detonation>;
  readonly registry: Registry;
  readonly now: () => number;
  readonly out: (text: string) => void;
  readonly err: (text: string) => void;
  readonly append: (path: string, line: string) => void;
  /** Colour the summary: a terminal is reading it. */
  readonly color?: boolean;
}

interface FeedArgs {
  readonly specs: string[];
  readonly recent?: number;
  readonly since?: number;
  readonly windowHours: number;
  readonly max: number;
  readonly outPath?: string;
  readonly json: boolean;
  readonly timeoutSeconds?: number;
  readonly disposable: boolean;
  readonly list: boolean;
}

const VALUE_FLAGS = ['--recent', '--since', '--window', '--max', '--out', '--timeout'];

function parseFeedArgs(argv: readonly string[]): FeedArgs | string {
  const specs: string[] = [];
  const values = new Map<string, string>();
  let json = false;
  let disposable = false;
  let list = false;
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index] ?? '';
    if (arg === '--json') {
      json = true;
    } else if (arg === '--disposable') {
      disposable = true;
    } else if (arg === '--list') {
      list = true;
    } else if (VALUE_FLAGS.includes(arg)) {
      const value = argv[index + 1];
      if (value === undefined || value.startsWith('--')) {
        return `${arg} needs a value`;
      }
      values.set(arg, value);
      index += 1;
    } else if (arg.startsWith('--')) {
      return `unknown option ${arg}`;
    } else {
      specs.push(arg);
    }
  }
  const number = (flag: string, least: number): number | string | undefined => {
    const text = values.get(flag);
    if (text === undefined) {
      return undefined;
    }
    const value = Number(text);
    return Number.isFinite(value) && value >= least
      ? value
      : `${flag} needs a number, ${String(least)} or more`;
  };
  const recent = number('--recent', 1);
  const since = number('--since', 0);
  const window = number('--window', 0);
  const max = number('--max', 1);
  const timeout = number('--timeout', 1);
  for (const value of [recent, since, window, max, timeout]) {
    if (typeof value === 'string') {
      return value;
    }
  }
  if (recent !== undefined && since !== undefined) {
    return '--recent and --since are two ways to say where to start: give one';
  }
  if (specs.length > 0 && (recent !== undefined || since !== undefined)) {
    return 'give packages, or read the registry with --recent / --since — not both';
  }
  if (specs.length === 0 && recent === undefined && since === undefined) {
    return 'nothing to detonate';
  }
  if (list && specs.length > 0) {
    return '--list is for reading the registry: with --recent or --since';
  }
  const outPath = values.get('--out');
  return {
    specs,
    ...(typeof recent === 'number' ? { recent: Math.floor(recent) } : {}),
    ...(typeof since === 'number' ? { since: Math.floor(since) } : {}),
    windowHours: typeof window === 'number' ? window : 24,
    max: typeof max === 'number' ? Math.floor(max) : 20,
    ...(outPath === undefined ? {} : { outPath }),
    json,
    ...(typeof timeout === 'number' ? { timeoutSeconds: timeout } : {}),
    disposable,
    list,
  };
}

const LABEL: Readonly<Record<DetonationVerdict, string>> = {
  malicious: 'MALICIOUS ',
  suspicious: 'suspicious',
  quiet: 'quiet     ',
  unknown: 'unknown   ',
};

const COLOR: Readonly<Record<DetonationVerdict | 'note', StyleName>> = {
  malicious: 'red',
  suspicious: 'yellow',
  quiet: 'green',
  unknown: 'gray',
  note: 'gray',
};

const PLAIN: Styler = createStyler(false);

/** A record as the few lines a person reads. */
export function formatRecord(record: FeedRecord, style: Styler = PLAIN): string {
  const name =
    record.version === null ? record.package : `${record.package}@${record.version}`;
  const lines = [
    `${style(COLOR[record.verdict], style('bold', LABEL[record.verdict]))}  ${style('bold', name)}`,
  ];
  for (const finding of record.findings) {
    const who = finding.package === null ? '' : `  [${finding.package}]`;
    lines.push(
      `    ${style(COLOR[finding.weight], finding.weight.padEnd(10))} ${finding.phase.padEnd(7)} ${finding.rule}${style('gray', who)}`,
      `               ${style('dim', finding.evidence)}`,
    );
  }
  if (record.verdict === 'unknown' && record.findings.length === 0) {
    const install = record.phases.install;
    lines.push(
      install.ran
        ? `    the install ended with code ${String(install.exitCode)}: nothing can be said`
        : '    the install could not be started',
    );
  }
  return `${lines.join('\n')}\n`;
}

const DISPOSABLE_NEEDED =
  'dephawk feed: a package from the registry is run only on a machine that is thrown away afterwards — ' +
  'the sandbox hides your files and closes the network, but loopback stays open on macOS and a process ' +
  'that detaches outlives the run. Say --disposable when this is such a machine (a CI runner, a container, a VM).\n';

export async function feedCommand(
  argv: readonly string[],
  deps: FeedDeps,
): Promise<number> {
  if (argv.includes('--help') || argv.includes('-h')) {
    deps.out(FEED_USAGE);
    return 0;
  }
  const args = parseFeedArgs(argv);
  if (typeof args === 'string') {
    deps.err(`dephawk feed: ${args}\n\n${FEED_USAGE}`);
    return 1;
  }
  const fromRegistry = args.specs.length === 0;
  if (
    !args.disposable &&
    !args.list &&
    (fromRegistry || args.specs.some((spec) => !isLocalSpec(spec)))
  ) {
    deps.err(DISPOSABLE_NEEDED);
    return 1;
  }

  const counts: Record<DetonationVerdict, number> = {
    malicious: 0,
    suspicious: 0,
    quiet: 0,
    unknown: 0,
  };
  let detonated = 0;
  const style = createStyler(deps.color === true);
  const detonateOne = async (
    spec: string,
    extra: Pick<FeedRecord, 'seq' | 'published'>,
  ): Promise<boolean> => {
    const result = await deps.detonate(
      spec,
      args.timeoutSeconds === undefined
        ? {}
        : { installTimeoutMs: args.timeoutSeconds * 1000 },
    );
    if (!result.ok) {
      // Not about the package: the sandbox could not be made. Nothing after
      // it would fare better.
      deps.err(`dephawk feed: ${result.reason}\n`);
      return false;
    }
    const record: FeedRecord = { ...result.record, ...extra };
    detonated += 1;
    counts[record.verdict] += 1;
    const line = JSON.stringify(record);
    if (args.outPath !== undefined) {
      deps.append(args.outPath, `${line}\n`);
    }
    deps.out(args.json ? `${line}\n` : formatRecord(record, style));
    return true;
  };

  let next: number | null = null;
  if (!fromRegistry) {
    for (const spec of args.specs) {
      if (!(await detonateOne(spec, {}))) {
        return 1;
      }
    }
  } else {
    let batch: ChangeBatch;
    try {
      batch =
        args.since !== undefined
          ? await deps.registry.since(args.since, 1000)
          : await deps.registry.recent(args.recent ?? 1);
    } catch (error) {
      deps.err(`dephawk feed: ${reason(error)}\n`);
      return 1;
    }
    const windowMs = args.windowHours * 3_600_000;
    // A package changed twice is looked at once, at its latest change.
    const latest = new Map<string, number>();
    for (const change of batch.changes) {
      if (!change.deleted) {
        latest.set(change.name, change.seq);
      }
    }
    let stale = 0;
    let listed = 0;
    next = args.since ?? null;
    for (const [name, seq] of [...latest].sort((a, b) => a[1] - b[1])) {
      if (detonated >= args.max) {
        break;
      }
      let fresh: FreshVersion | null;
      try {
        fresh = freshVersion(await deps.registry.packument(name), deps.now(), windowMs);
      } catch (error) {
        if (!(error instanceof RegistryFeedError)) {
          throw error;
        }
        deps.err(`dephawk feed: ${error.message} — passed over\n`);
        next = seq;
        continue;
      }
      next = seq;
      if (fresh === null) {
        stale += 1;
        continue;
      }
      if (args.list) {
        listed += 1;
        const hooks = Object.keys(fresh.lifecycle);
        deps.out(
          args.json
            ? `${JSON.stringify({ ...fresh, seq })}\n`
            : `${fresh.name}@${fresh.version}  ${fresh.published}` +
                `${fresh.firstRelease ? '  first release' : ''}` +
                `${hooks.length > 0 ? `  runs ${hooks.join(', ')}` : ''}\n`,
        );
        if (listed >= args.max) {
          break;
        }
        continue;
      }
      const ok = await detonateOne(`${fresh.name}@${fresh.version}`, {
        seq,
        published: fresh.published,
      });
      if (!ok) {
        return 1;
      }
    }
    // Everything read was looked at: the next read starts after all of it.
    if (detonated < args.max && listed < args.max && batch.lastSeq !== null) {
      next = batch.lastSeq;
    }
    deps.err(
      `dephawk feed: ${String(latest.size)} packages changed, ${String(stale)} with nothing new in the last ${String(args.windowHours)} h\n`,
    );
    if (args.list) {
      deps.err(
        `dephawk feed: ${String(listed)} listed, none run${next === null ? '' : `. Next: --since ${String(next)}`}\n`,
      );
      return 0;
    }
  }

  deps.err(
    `dephawk feed: ${String(detonated)} detonated — ${String(counts.malicious)} malicious, ` +
      `${String(counts.suspicious)} suspicious, ${String(counts.quiet)} quiet, ${String(counts.unknown)} unknown` +
      `${next === null ? '' : `. Next: --since ${String(next)}`}\n`,
  );
  return counts.malicious > 0 ? 2 : 0;
}

function reason(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
