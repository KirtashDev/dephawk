import { isIpLiteral } from './egress.js';
import type { DhEvent } from './event.js';
import { extractHost } from './host.js';
import { redactSecrets, stripControlChars } from './redact.js';
import {
  detectDnsTunnels,
  detectHostBeacons,
  detectExfilChains,
  detectTechnique,
  type Technique,
} from './threat.js';

/**
 * A package run on purpose, to see what it does: installed and then imported
 * inside a sandbox, with decoy credentials where real ones would be, and the
 * result judged.
 *
 * What comes out is a verdict about *behaviour seen in one run*. `malicious`
 * is for moves nothing legitimate makes from inside a dependency; `suspicious`
 * is for a person to look at; `quiet` means nothing was seen — which a payload
 * that waits, or that recognised where it was, also earns. It is never "safe".
 */
export type DetonationPhase = 'install' | 'import';

/** How much a finding weighs: decides the verdict, or is only written down. */
export type FindingWeight = 'malicious' | 'suspicious' | 'note';

export type DetonationVerdict = 'malicious' | 'suspicious' | 'quiet' | 'unknown';

/** A connection asked of the egress proxy, and whether it was let through. */
export interface DetonationAttempt {
  readonly host: string;
  readonly port: number;
  readonly allowed: boolean;
}

export interface PhaseRecord {
  readonly phase: DetonationPhase;
  /** False when the command could not be started at all. */
  readonly started: boolean;
  readonly exitCode: number;
  readonly timedOut: boolean;
  /** What the package under test did — see {@link ownEvents}. */
  readonly events: readonly DhEvent[];
  readonly attempts: readonly DetonationAttempt[];
}

export interface Finding {
  readonly rule: string;
  readonly weight: FindingWeight;
  readonly phase: DetonationPhase;
  /** Who did it; `null` for a script with no file of its own. */
  readonly package: string | null;
  readonly evidence: string;
}

export interface Judgement {
  readonly verdict: DetonationVerdict;
  readonly findings: readonly Finding[];
}

/**
 * What each recognised technique weighs when a freshly installed package does
 * it unprompted. `malicious` only where there is no innocent version of the
 * move; a technique some real package has a reason for is `suspicious`, and a
 * person decides. Every technique is listed, so a new one cannot be added to
 * dephawk without deciding this.
 */
export const TECHNIQUE_WEIGHT: Readonly<Record<Technique, FindingWeight>> = {
  'cloud-metadata': 'malicious',
  'ci-workflow-persistence': 'malicious',
  'editor-hook-persistence': 'malicious',
  'service-persistence': 'malicious',
  'registry-publish': 'malicious',
  'destructive-wipe': 'malicious',
  'agent-instruction-tamper': 'malicious',
  'secret-egress': 'malicious',
  // Real packages have a version of these: an old husky wrote git hooks from
  // its install script, a release tool asks for the job's identity, an AI
  // tool reads its own credentials, an app talks to its own Redis.
  'git-hook-persistence': 'suspicious',
  'manifest-tamper': 'suspicious',
  'alt-runtime-escape': 'suspicious',
  'ai-credential-theft': 'suspicious',
  'ci-oidc-token-theft': 'suspicious',
  'dead-drop-c2': 'suspicious',
  'local-service-pivot': 'suspicious',
  'detached-process': 'suspicious',
  'executable-drop': 'suspicious',
  'tls-verification-disabled': 'suspicious',
  'dns-bypass': 'suspicious',
};

const EVIDENCE_LENGTH = 200;

function evidence(text: string): string {
  const clean = stripControlChars(redactSecrets(text));
  return clean.length > EVIDENCE_LENGTH ? `${clean.slice(0, EVIDENCE_LENGTH)}…` : clean;
}

export interface OwnEventOptions {
  /**
   * The package manager's own packages, by name. Used only where there is no
   * stack to go by: a name is something a package can give itself.
   */
  readonly isToolchain: (pkg: string) => boolean;
  /** Directories whose files are the run's own: the project, the cache. */
  readonly scratch: readonly string[];
}

function insideAny(path: string, directories: readonly string[]): boolean {
  return directories.some(
    (directory) => path === directory || path.startsWith(`${directory}/`),
  );
}

const NPM_FRAME = /\/node_modules\/npm\//;
const INLINE_FRAME = /\[(?:eval|stdin)\]/;

/**
 * `node:fs`, or a built-in with nowhere to point at: `Promise (<anonymous>)`,
 * which V8 also writes as line 0, column 0. Code that was `eval`ed has a line.
 */
const isRuntimeFrame = (frame: string): boolean =>
  /(?:^at |\()node:/.test(frame) || /\(<anonymous>(?::0:0)?\)$/.test(frame);

/**
 * Whether a call came from the package manager and nothing else: every frame
 * is npm's own code, in npm's own place, or the runtime's.
 *
 * By place and not by name, because a name can be borrowed: a tarball may
 * bundle a `node_modules/pacote` of its own, and a script may call npm's
 * copy of a library to do its writing for it. The first is inside the run's
 * directories and so is not npm; the second has the script's own frame under
 * npm's, and one frame that is not npm's is enough.
 */
function isToolchainStack(stack: readonly string[], scratch: readonly string[]): boolean {
  let npm = false;
  for (const frame of stack) {
    if (isRuntimeFrame(frame)) {
      continue;
    }
    if (
      !NPM_FRAME.test(frame) ||
      INLINE_FRAME.test(frame) ||
      scratch.some((directory) => frame.includes(`${directory}/`))
    ) {
      return false;
    }
    npm = true;
  }
  return npm;
}

/** A lead worth naming: `(unattributed)` is the absence of one. */
function leadOf(event: DhEvent): string | undefined {
  return [event.initiator, event.handle].find(
    (name) => name !== undefined && !name.startsWith('('),
  );
}

/**
 * What the package under test did, out of everything recorded.
 *
 * In a detonation there is no application: whatever is not the package manager
 * is the package. So a script with no file of its own counts (`node -e "…"` in
 * a lifecycle hook), and so does a file run from outside `node_modules`.
 * Reads and writes of the run's own scratch files are dropped — that is the
 * install working — unless what was written is itself a recognised move.
 */
export function ownEvents(
  events: readonly DhEvent[],
  options: OwnEventOptions,
): DhEvent[] {
  return events.filter((event) => {
    if (event.stack.length > 0) {
      if (isToolchainStack(event.stack, options.scratch)) {
        return false;
      }
    } else if (event.origin === 'dependency') {
      if (event.package === null || options.isToolchain(event.package)) {
        return false;
      }
    } else if (event.origin === 'unknown') {
      const lead = leadOf(event);
      if (lead === undefined || options.isToolchain(lead)) {
        return false;
      }
    }
    if (
      (event.capability === 'fs.read' || event.capability === 'fs.write') &&
      insideAny(event.detail, options.scratch) &&
      // A workflow, a git hook, an agent's instructions: the project is where
      // those are planted, and being inside it is no excuse.
      detectTechnique(event.capability, event.detail, event.origin) === null
    ) {
      return false;
    }
    return true;
  });
}

/** Who to name for an event, and whether that is known or only a lead. */
function actor(event: DhEvent): { name: string | null; sure: boolean } {
  if (event.origin === 'dependency') {
    return { name: event.package, sure: true };
  }
  if (event.origin === 'unknown') {
    // A script given on the command line has no file and so no package — and
    // no doubt about it either: its own frame is on the stack.
    if (event.stack.some((frame) => INLINE_FRAME.test(frame))) {
      return { name: null, sure: true };
    }
    return { name: leadOf(event) ?? null, sure: false };
  }
  return { name: null, sure: true };
}

/**
 * Programs that fetch and run: what a lifecycle script that is one line of
 * shell reaches for. Matched as whole words, and `| sh` wherever it appears.
 */
const DOWNLOADER =
  /(?:^|[\s;&|(`'"/])(?:curl|wget|nc|ncat|powershell|pwsh|certutil|bitsadmin)(?=$|[\s;&|)`'"])|\bbase64\s+(?:-d|-D|--decode)\b|\|\s*(?:ba|z|da)?sh\b/i;

export function isShellDownloader(command: string): boolean {
  return DOWNLOADER.test(command);
}

/** `.npmrc` holds settings as well as tokens: reading it is not, alone, theft. */
function isNpmrc(path: string): boolean {
  return /(^|\/)\.npmrc$/.test(path);
}

const looksLikePath = (detail: string): boolean =>
  detail.startsWith('/') || detail.startsWith('~');

const LIFECYCLE_HOOKS: readonly string[] = ['preinstall', 'install', 'postinstall'];

export interface JudgeOptions {
  /** The lifecycle scripts of the package under test, as its manifest has them. */
  readonly lifecycle?: Readonly<Record<string, string>>;
}

const RANK: Readonly<Record<FindingWeight, number>> = {
  malicious: 2,
  suspicious: 1,
  note: 0,
};

/** The verdict on a detonation, and everything it rests on. */
export function judgeDetonation(
  phases: readonly PhaseRecord[],
  options: JudgeOptions = {},
): Judgement {
  const findings: Finding[] = [];
  const seen = new Set<string>();
  const add = (finding: Finding): void => {
    const key = `${finding.rule}\u0000${finding.phase}\u0000${finding.package ?? ''}\u0000${finding.evidence}`;
    if (!seen.has(key)) {
      seen.add(key);
      findings.push(finding);
    }
  };

  for (const [hook, script] of Object.entries(options.lifecycle ?? {})) {
    if (LIFECYCLE_HOOKS.includes(hook) && isShellDownloader(script)) {
      add({
        rule: 'lifecycle-downloader',
        weight: 'suspicious',
        phase: 'install',
        package: null,
        evidence: evidence(`${hook}: ${script}`),
      });
    }
  }

  for (const record of phases) {
    const { phase, events } = record;
    const refused = record.attempts.filter((attempt) => !attempt.allowed);
    let fileSecret: DhEvent | null = null;

    for (const event of events) {
      const who = actor(event);
      const technique = detectTechnique(event.capability, event.detail, event.origin);
      if (technique !== null) {
        const weight = TECHNIQUE_WEIGHT[technique];
        add({
          rule: technique,
          // A lead is not an attribution: it is never what convicts.
          weight: weight === 'malicious' && !who.sure ? 'suspicious' : weight,
          phase,
          package: who.name,
          evidence: evidence(event.detail),
        });
      }

      if (event.sensitive && event.capability === 'fs.read') {
        if (fileSecret === null && !isNpmrc(event.detail)) {
          fileSecret = event;
        }
        add({
          rule: 'credential-read',
          weight: isNpmrc(event.detail) ? 'note' : 'suspicious',
          phase,
          package: who.name,
          evidence: evidence(event.detail),
        });
      } else if (event.sensitive && event.capability === 'env.read') {
        add({
          rule: 'secret-env-read',
          weight: 'note',
          phase,
          package: who.name,
          evidence: evidence(event.detail),
        });
      }

      if (event.capability === 'process.spawn') {
        if (isShellDownloader(event.detail)) {
          add({
            rule: 'shell-downloader',
            weight: 'suspicious',
            phase,
            package: who.name,
            evidence: evidence(event.detail),
          });
        } else if (phase === 'import') {
          add({
            rule: 'spawn-at-import',
            weight: 'note',
            phase,
            package: who.name,
            evidence: evidence(event.detail),
          });
        }
      }

      // At install the proxy saw every connection, whoever made it. At import
      // there is no proxy: what the monitor recorded is the record.
      if (phase === 'import' && event.capability === 'net.connect') {
        const host = extractHost(event.detail);
        add({
          rule: isIpLiteral(host) ? 'network-to-address' : 'network-at-import',
          weight: isIpLiteral(host) ? 'suspicious' : 'note',
          phase,
          package: who.name,
          evidence: evidence(event.detail),
        });
      }
    }

    for (const chain of detectExfilChains(events)) {
      const file = looksLikePath(chain.secret) && !isNpmrc(chain.secret);
      add({
        rule: file ? 'credential-exfiltration' : 'secret-then-network',
        weight: file ? 'malicious' : 'suspicious',
        phase,
        package: chain.package,
        evidence: evidence(`read ${chain.secret}, then reached ${chain.sink}`),
      });
    }

    for (const tunnel of detectDnsTunnels(events)) {
      add({
        rule: 'dns-tunnel',
        weight: 'malicious',
        phase,
        package: tunnel.package,
        evidence: evidence(`${String(tunnel.queries)} lookups under ${tunnel.apex}`),
      });
    }

    for (const beacon of detectHostBeacons(events)) {
      add({
        rule: 'host-identity-in-dns-name',
        weight: 'malicious',
        phase,
        package: beacon.package,
        evidence: evidence(beacon.name),
      });
    }

    for (const attempt of refused) {
      const address = isIpLiteral(attempt.host);
      add({
        rule: address ? 'network-to-address' : 'network-attempt',
        weight: address ? 'suspicious' : 'note',
        phase,
        package: null,
        evidence: evidence(`${attempt.host}:${String(attempt.port)}`),
      });
    }

    // The read was JavaScript and the sending was not (`curl` from a script):
    // no one stack holds both, but one phase did.
    const first = refused[0];
    if (fileSecret !== null && first !== undefined) {
      add({
        rule: 'credential-read-with-egress',
        weight: 'malicious',
        phase,
        package: actor(fileSecret).name,
        evidence: evidence(
          `read ${fileSecret.detail}; ${first.host}:${String(first.port)} was tried in the same ${phase}`,
        ),
      });
    }

    if (record.timedOut) {
      add({
        rule: 'timed-out',
        weight: 'note',
        phase,
        package: null,
        evidence: `the ${phase} did not finish and was stopped`,
      });
    }
  }

  findings.sort((a, b) => RANK[b.weight] - RANK[a.weight]);

  const worst = findings[0]?.weight;
  if (worst === 'malicious' || worst === 'suspicious') {
    return { verdict: worst, findings };
  }
  // Nothing seen — but only a run that got to the end can say so.
  const install = phases.find((record) => record.phase === 'install');
  const complete =
    install !== undefined &&
    install.started &&
    install.exitCode === 0 &&
    phases.every((record) => !record.timedOut);
  return { verdict: complete ? 'quiet' : 'unknown', findings };
}

/** One detonation, as a line of the feed. */
export interface FeedRecord {
  readonly package: string;
  readonly version: string | null;
  readonly verdict: DetonationVerdict;
  readonly findings: readonly Finding[];
  /** The package's own lifecycle scripts. */
  readonly lifecycle: Readonly<Record<string, string>>;
  readonly network: {
    readonly reached: readonly string[];
    readonly refused: readonly string[];
  };
  readonly phases: Readonly<
    Record<
      DetonationPhase,
      { readonly ran: boolean; readonly exitCode: number; readonly timedOut: boolean }
    >
  >;
  /** ISO time of the detonation, and the dephawk that did it. */
  readonly detonatedAt: string;
  readonly tool: string;
  readonly platform: string;
  /** The registry's sequence number for the change that led here. */
  readonly seq?: number;
  /** When the registry says the version was published. */
  readonly published?: string;
}

/** The lifecycle scripts worth showing, cleaned for a report. */
export function lifecycleOf(scripts: unknown): Record<string, string> {
  const found: Record<string, string> = {};
  if (typeof scripts !== 'object' || scripts === null) {
    return found;
  }
  for (const hook of LIFECYCLE_HOOKS) {
    const script = (scripts as Record<string, unknown>)[hook];
    if (typeof script === 'string' && script.length > 0) {
      found[hook] = evidence(script);
    }
  }
  return found;
}
