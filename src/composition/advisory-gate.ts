import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import {
  AdvisoryFeedError,
  findMalicious,
  OSV_ENDPOINT,
  type Fetch,
  type MaliciousPackage,
} from '../adapters/advisories/osv.js';
import {
  BINARY_LOCKFILES,
  isPublicPackage,
  LOCKFILES,
  privateRegistries,
  readLockfile,
  type LockedPackage,
  type PrivateRegistries,
} from '../domain/lockfile.js';
import { stripControlChars } from '../domain/redact.js';

/**
 * The check an install firewall makes, in front of `dephawk guard`: is
 * anything this install will put on disk already known to be malware?
 *
 * dephawk's own answer to a bad package is to watch what it does. That is the
 * only answer for one nobody has reported yet — and it is a worse answer than
 * necessary for one that somebody has, because it lets the thing be installed
 * first. So before the command runs, the lockfile is read and every package in
 * it is looked up in the OpenSSF malicious-packages advisories; after it runs,
 * whatever the install added to the lockfile is looked up too.
 *
 * It is opt-in, because it tells a third party which packages a project uses.
 */
export type AdvisoryMode = 'off' | 'on' | 'strict';

export interface AdvisoryGateOptions {
  /** `strict` stops when the feed cannot be reached; `on` says so and goes on. */
  readonly mode: Exclude<AdvisoryMode, 'off'>;
  readonly endpoint?: string;
  /** Scopes (`@acme`) and names never sent to the feed. */
  readonly privateScopes?: readonly string[];
  /** Registries the settings call private: their packages are not sent either. */
  readonly privateRegistries?: PrivateRegistries;
  readonly write?: (text: string) => void;
  readonly fetch?: Fetch;
}

export interface Locked {
  readonly packages: readonly LockedPackage[];
  /** The lockfiles that were read. */
  readonly files: readonly string[];
  /** Lockfiles present that cannot be read (Bun's binary one). */
  readonly unreadable: readonly string[];
  /** Lockfiles that are there and could not be followed: nothing of theirs was checked. */
  readonly unparsed: readonly string[];
}

/** Everything the lockfiles in `directory` pin. */
export function readLockfiles(directory: string): Locked {
  const packages = new Map<string, LockedPackage>();
  const files: string[] = [];
  const unparsed: string[] = [];
  for (const file of LOCKFILES) {
    const path = join(directory, file);
    if (!existsSync(path)) {
      continue;
    }
    let text: string;
    try {
      text = readFileSync(path, 'utf8');
    } catch {
      continue;
    }
    files.push(file);
    const read = readLockfile(file, text);
    if (!read.understood) {
      unparsed.push(file);
    }
    for (const pkg of read.packages) {
      packages.set(`${pkg.name}@${pkg.version}`, pkg);
    }
  }
  const unreadable = BINARY_LOCKFILES.filter(
    (file) => existsSync(join(directory, file)) && !files.includes('bun.lock'),
  );
  return { packages: [...packages.values()], files, unreadable, unparsed };
}

/** Which registries the settings here call private (see `privateRegistries`). */
export function privateRegistriesHere(
  directory: string,
  env: NodeJS.ProcessEnv,
): PrivateRegistries {
  const home = env['HOME'] ?? homedir();
  const configs: string[] = [];
  for (const path of [
    join(directory, '.npmrc'),
    join(directory, '.yarnrc.yml'),
    join(home, '.npmrc'),
    join(home, '.yarnrc.yml'),
  ]) {
    try {
      configs.push(readFileSync(path, 'utf8'));
    } catch {
      // not there
    }
  }
  return privateRegistries(configs, env);
}

/**
 * - `clear`     — asked, and nothing in the list is known malware.
 * - `refused`   — something is. It has been printed.
 * - `unchecked` — the feed could not be asked; in `strict` mode that is a stop.
 */
export type GateOutcome = 'clear' | 'refused' | 'unchecked';

export interface GateResult {
  readonly outcome: GateOutcome;
  readonly malicious: readonly MaliciousPackage[];
}

const safe = (text: string): string => stripControlChars(text);

/** Look `packages` up, and print what was found. `when` words the message. */
export async function checkAdvisories(
  packages: readonly LockedPackage[],
  when: 'before' | 'after',
  options: AdvisoryGateOptions,
): Promise<GateResult> {
  const write =
    options.write ?? ((text: string): void => void process.stderr.write(text));
  const endpoint = options.endpoint ?? OSV_ENDPOINT;
  const askable = packages.filter((pkg) =>
    isPublicPackage(pkg, options.privateScopes ?? [], options.privateRegistries),
  );
  if (askable.length === 0) {
    return { outcome: 'clear', malicious: [] };
  }

  let malicious: MaliciousPackage[];
  try {
    malicious = await findMalicious(askable, {
      endpoint,
      ...(options.fetch === undefined ? {} : { fetch: options.fetch }),
    });
  } catch (error) {
    const why = error instanceof AdvisoryFeedError ? error.message : 'the lookup failed';
    write(
      options.mode === 'strict'
        ? `dephawk: the advisory feed could not be asked (${safe(why)}), and --advisories=strict says not to go on without it\n`
        : `dephawk: the advisory feed could not be asked (${safe(why)}) — going on without it. --advisories=strict stops instead.\n`,
    );
    return { outcome: 'unchecked', malicious: [] };
  }

  const skipped = packages.length - askable.length;
  const kept = skipped === 0 ? '' : ` (${String(skipped)} private, not sent)`;
  if (malicious.length === 0) {
    write(
      `dephawk: ${String(askable.length)} package${askable.length === 1 ? '' : 's'} checked against the malware advisories at ${safe(endpoint)}${kept} — none listed\n`,
    );
    return { outcome: 'clear', malicious };
  }

  const width = Math.max(...malicious.map((hit) => `${hit.name}@${hit.version}`.length));
  const many =
    malicious.length === 1 ? 'a package' : `${String(malicious.length)} packages`;
  write(
    when === 'before'
      ? `\ndephawk: not running it — the lockfile names ${many} published as malware:\n\n`
      : `\ndephawk: this install added ${many} published as malware:\n\n`,
  );
  for (const hit of malicious) {
    const what = `${hit.name}@${hit.version}`.padEnd(width);
    const summary = hit.summary === undefined ? '' : `  ${hit.summary}`;
    write(`  ${safe(what)}  ${safe(hit.ids.join(', '))}${safe(summary)}\n`);
  }
  write(`\n  advisories: ${safe(endpoint)}/v1/vulns/<id>${kept}\n`);
  write(
    when === 'before'
      ? '\nNothing was run. Remove what is listed from package.json and the lockfile, then try again.\n'
      : '\nWhat is listed is on disk now. Remove it, and treat anything its install or import could reach as exposed.\n',
  );
  return { outcome: 'refused', malicious };
}
