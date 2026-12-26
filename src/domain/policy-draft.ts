import { envWriteName, type Capability } from './capability.js';
import type { DhEvent } from './event.js';
import { extractHost } from './host.js';
import { isLocalDestination, parseFlow, parseSource } from './flow.js';
import type { PackagePolicy, Policy } from './policy.js';

/**
 * Turning an observed run into a starting policy.
 *
 * Writing a policy by hand is the thing that stops people turning `--enforce`
 * (or `--fail-on violation`) on: a real project has dependencies that
 * legitimately reach the network, shell out, and read `.npmrc`, and every one
 * of them has to be allowlisted before the first green run. So dephawk watches
 * a run and drafts the allowlist that would have made it pass.
 *
 * **This grants whatever it saw.** If something malicious is already in the
 * tree, drafting from a run permits its exfiltration as readily as it permits
 * your HTTP client's API calls — dephawk cannot tell intent from behaviour. The
 * draft is a starting point for review, and every entry carries a note saying
 * what produced it so that review is possible. {@link PackageNote.needsReview}
 * marks the grants that hand over general-purpose power and should not be
 * accepted without knowing why the package wants them.
 */

/** What was observed for one package, so a human can judge the draft. */
export interface PackageNote {
  readonly package: string;
  /** One line per distinct thing the package did. */
  readonly observations: readonly string[];
  /** Capabilities granted here that deserve a hard look. */
  readonly needsReview: readonly Capability[];
}

export interface PolicyDraft {
  readonly policy: Policy;
  readonly notes: readonly PackageNote[];
  /**
   * Findings dephawk could not pin on a package. Never drafted into a rule:
   * the only place to put them is the default bucket, which would weaken it for
   * every package at once.
   */
  readonly unattributed: readonly string[];
}

export interface DraftOptions {
  /** Home directory, rewritten to `~` so the draft is portable. */
  readonly homeDir?: string;
}

/**
 * Capabilities that grant open-ended power rather than access to one named
 * thing. A host allowlist is bounded; `spawn: true` is not.
 */
const NEEDS_REVIEW: readonly Capability[] = [
  'process.spawn',
  'process.native',
  'code.eval',
  'net.listen',
  'process.memory',
  // Not open-ended, but every variable whose write is recorded at all is one
  // that changes how the process treats TLS, what Node loads, or whether
  // dephawk is watching — granting one deserves the same second look.
  'env.write',
  // A drafted `flows` entry says "this secret may be sent to that host". It is
  // drafted so the run passes; whether it *should* is the question to ask.
  'data.egress',
  // A path, so bounded — but what is granted is leaving a program there.
  'fs.executable',
];

interface Grants {
  hosts: Set<string>;
  envVars: Set<string>;
  reads: Set<string>;
  writes: Set<string>;
  executables: Set<string>;
  spawn: boolean;
  native: boolean;
  evaluate: boolean;
  memory: boolean;
  listen: boolean;
  /** Source → the destinations it was seen going to. */
  flows: Map<string, Set<string>>;
  via: Set<string>;
  observations: Set<string>;
  reviewable: Set<Capability>;
}

/**
 * Draft the policy that would have permitted everything in `events`.
 *
 * Only denials are drafted — those are exactly the calls that would fail a run
 * — and only where they were attributed to a dependency.
 */
export function draftPolicy(
  events: readonly DhEvent[],
  options: DraftOptions = {},
): PolicyDraft {
  const home = options.homeDir ?? '';
  const byPackage = new Map<string, Grants>();
  const unattributed = new Set<string>();

  for (const event of events) {
    if (event.allowed) {
      continue;
    }
    if (event.package === null) {
      // Where the work began is a lead for whoever reviews the draft — still
      // not a grant: nothing here is written into any package's policy.
      const lead = event.initiator === undefined ? '' : ` (began in ${event.initiator})`;
      unattributed.add(`${event.capability} ${shorten(event.detail, home)}${lead}`);
      continue;
    }
    const grants = grantsFor(byPackage, event.package);
    record(grants, event, home);
    // Whoever reached this through the package is written down beside the
    // grant, so the draft can ask for everyone involved without refusing the
    // run it was drafted from. A name here is a thing to review, like a grant.
    for (const other of event.via ?? []) {
      if (other !== event.package && other !== UNATTRIBUTED) {
        grants.via.add(other);
      }
    }
  }

  const packages: Record<string, PackagePolicy> = {};
  const notes: PackageNote[] = [];

  for (const name of [...byPackage.keys()].sort()) {
    const grants = byPackage.get(name)!;
    packages[name] = toPackagePolicy(grants);
    notes.push({
      package: name,
      observations: [...grants.observations].sort(),
      needsReview: NEEDS_REVIEW.filter((capability) => grants.reviewable.has(capability)),
    });
  }

  return {
    policy: {
      mode: 'observe',
      authority: 'chain',
      // Left deny-by-default on purpose: the draft's value is that everything
      // not seen stays refused, including calls dephawk could not attribute.
      default: { net: { connect: [] }, spawn: false, env: false },
      packages,
    },
    notes,
    unattributed: [...unattributed].sort(),
  };
}

/** How a handle nobody could be named for is recorded — never a package. */
const UNATTRIBUTED = '(unattributed)';

function grantsFor(byPackage: Map<string, Grants>, name: string): Grants {
  const existing = byPackage.get(name);
  if (existing !== undefined) {
    return existing;
  }
  const created: Grants = {
    hosts: new Set(),
    envVars: new Set(),
    reads: new Set(),
    writes: new Set(),
    executables: new Set(),
    spawn: false,
    native: false,
    evaluate: false,
    memory: false,
    listen: false,
    flows: new Map(),
    via: new Set(),
    observations: new Set(),
    reviewable: new Set(),
  };
  byPackage.set(name, created);
  return created;
}

function record(grants: Grants, event: DhEvent, home: string): void {
  const detail = shorten(event.detail, home);

  switch (event.capability) {
    case 'net.connect':
    case 'net.resolve': {
      const host = extractHost(event.detail);
      grants.hosts.add(host);
      grants.observations.add(`connected to ${host}`);
      break;
    }
    case 'net.listen':
      grants.listen = true;
      grants.reviewable.add('net.listen');
      grants.observations.add(`opened an inbound listener (${detail})`);
      break;
    case 'env.read':
      grants.envVars.add(event.detail);
      grants.observations.add(`read the secret ${event.detail}`);
      break;
    case 'env.write':
      grants.envVars.add(envWriteName(event.detail));
      grants.reviewable.add('env.write');
      grants.observations.add(`set the environment variable ${event.detail}`);
      break;
    case 'fs.read':
      grants.reads.add(detail);
      grants.observations.add(`read ${detail}`);
      break;
    case 'fs.write':
      grants.writes.add(detail);
      grants.observations.add(`wrote ${detail}`);
      break;
    case 'fs.executable':
      grants.executables.add(detail);
      grants.reviewable.add('fs.executable');
      grants.observations.add(`made ${detail} executable, outside the project`);
      break;
    case 'process.spawn':
      grants.spawn = true;
      grants.reviewable.add('process.spawn');
      grants.observations.add(`spawned ${detail}`);
      break;
    case 'process.native':
      grants.native = true;
      grants.reviewable.add('process.native');
      grants.observations.add(`loaded the native addon ${detail}`);
      break;
    case 'code.eval':
      grants.evaluate = true;
      grants.reviewable.add('code.eval');
      grants.observations.add('executed dynamically compiled code');
      break;
    case 'process.memory':
      grants.memory = true;
      grants.reviewable.add('process.memory');
      grants.observations.add(`dumped process memory (${detail})`);
      break;
    case 'os.info':
      // Never denied, so it never needs a rule.
      break;
    case 'data.egress': {
      const flow = parseFlow(event.detail);
      if (flow === null) {
        break;
      }
      const source = shortenSource(flow.source, home);
      const destination = isLocalDestination(flow.destination)
        ? flow.destination
        : extractHost(flow.destination);
      const destinations = grants.flows.get(source) ?? new Set<string>();
      grants.flows.set(source, destinations);
      destinations.add(destination);
      grants.reviewable.add('data.egress');
      grants.observations.add(`sent ${source} to ${destination}`);
      break;
    }
  }
}

/** `file:/home/ci/.npmrc` → `file:~/.npmrc`; an `env:` source is left alone. */
function shortenSource(source: string, home: string): string {
  const parsed = parseSource(source);
  return parsed?.kind === 'file' ? `file:${shorten(parsed.name, home)}` : source;
}

function toPackagePolicy(grants: Grants): PackagePolicy {
  const policy: {
    net?: { connect?: readonly string[]; listen?: boolean };
    fs?: { read?: readonly string[]; write?: readonly string[] };
    spawn?: boolean;
    native?: boolean;
    eval?: boolean;
    memory?: boolean;
    env?: readonly string[];
    flows?: Record<string, readonly string[]>;
    via?: readonly string[];
  } = {};

  if (grants.hosts.size > 0 || grants.listen) {
    policy.net = {
      ...(grants.hosts.size > 0 ? { connect: sorted(grants.hosts) } : {}),
      ...(grants.listen ? { listen: true } : {}),
    };
  }
  if (grants.reads.size > 0 || grants.writes.size > 0 || grants.executables.size > 0) {
    policy.fs = {
      ...(grants.reads.size > 0 ? { read: sorted(grants.reads) } : {}),
      ...(grants.writes.size > 0 ? { write: sorted(grants.writes) } : {}),
      ...(grants.executables.size > 0 ? { executable: sorted(grants.executables) } : {}),
    };
  }
  if (grants.spawn) {
    policy.spawn = true;
  }
  if (grants.native) {
    policy.native = true;
  }
  if (grants.evaluate) {
    policy.eval = true;
  }
  if (grants.memory) {
    policy.memory = true;
  }
  if (grants.envVars.size > 0) {
    policy.env = sorted(grants.envVars);
  }
  if (grants.flows.size > 0) {
    const flows: Record<string, readonly string[]> = {};
    for (const source of [...grants.flows.keys()].sort()) {
      flows[source] = sorted(grants.flows.get(source) ?? new Set());
    }
    policy.flows = flows;
  }
  if (grants.via.size > 0) {
    policy.via = sorted(grants.via);
  }
  return policy;
}

function sorted(values: ReadonlySet<string>): readonly string[] {
  return [...values].sort();
}

/** Rewrite the home directory back to `~` so the draft travels. */
function shorten(detail: string, home: string): string {
  if (home.length === 0) {
    return detail;
  }
  const prefix = home.endsWith('/') ? home : `${home}/`;
  return detail.startsWith(prefix) ? `~/${detail.slice(prefix.length)}` : detail;
}
