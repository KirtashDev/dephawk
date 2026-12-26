import { loadBuiltin } from '../interceptors/support.js';

const { homedir } = loadBuiltin('node:os') as { homedir: () => string };
import {
  PERMISSIVE_POLICY,
  type EnvPolicy,
  type FlowPolicy,
  type FsPolicy,
  type Mode,
  type NetPolicy,
  type PackagePolicy,
  type Policy,
} from '../../domain/policy.js';
import type { InstallerProfile } from '../../domain/installer.js';

/**
 * Defensive normalisation of untrusted config into a valid {@link Policy}.
 *
 * Config comes from a user-authored file or a JSON env var, so it is `unknown`.
 * Anything malformed is dropped rather than trusted.
 *
 * Filesystem patterns may start with `~/`, which is expanded here. A config is
 * meant to be committed and run on other people's machines and in CI, and
 * `/Users/alice/.npmrc` is true in exactly one of those places — so the
 * portable spelling has to work, or every generated config would be
 * machine-specific.
 */
export interface NormalizeOptions {
  /** Home directory `~/` expands to. Defaults to the current user's. */
  readonly homeDir?: string;
  /**
   * Keep `installer`. Only for the policy the CLI itself hands the process
   * tree: in a config file the key is dropped like any other unknown one, so
   * nothing a project commits can name a directory as "the package manager".
   */
  readonly fromCli?: boolean;
}

export function normalizePolicy(input: unknown, options: NormalizeOptions = {}): Policy {
  if (!isRecord(input)) {
    return PERMISSIVE_POLICY;
  }

  const home = options.homeDir ?? safeHomeDir();

  // Null-prototype so a later `Object.prototype[<pkgname>] = { spawn: true, … }`
  // cannot make `packages[name]` inherit an attacker-shaped bucket instead of
  // falling through to the deny-by-default. Every stored policy object below is
  // built the same way, so no capability read at runtime can consult a polluted
  // prototype. Reproduced: a dependency set `Object.prototype[itsOwnName]` to an
  // allow-all bucket and spawned a process under `--enforce`.
  const packages = Object.create(null) as Record<string, PackagePolicy>;
  const packagesInput = input['packages'];
  if (isRecord(packagesInput)) {
    for (const [name, value] of Object.entries(packagesInput)) {
      if (name === '__proto__') {
        continue; // never let a bucket named __proto__ touch the prototype
      }
      packages[name] = normalizePackagePolicy(value, home);
    }
  }

  const authority = input['authority'];
  const installer =
    options.fromCli === true ? normalizeInstaller(input['installer']) : null;
  return {
    mode: normalizeMode(input['mode']) ?? PERMISSIVE_POLICY.mode,
    ...(authority === 'chain' || authority === 'caller' ? { authority } : {}),
    ...(installer === null ? {} : { installer }),
    default: normalizePackagePolicy(input['default'], home),
    packages,
  };
}

/** A list of non-empty strings, or null when it is anything else. */
function stringList(value: unknown): string[] | null {
  return Array.isArray(value) &&
    value.every((each) => typeof each === 'string' && each.length > 0)
    ? (value as string[])
    : null;
}

/**
 * The package manager `guard` named, or null when it is not all there. A
 * profile with a piece missing is dropped whole: half of one is a grant
 * nobody decided on.
 */
function normalizeInstaller(input: unknown): InstallerProfile | null {
  if (!isRecord(input)) {
    return null;
  }
  const name = input['name'];
  const roots = stringList(input['roots']);
  const registries = stringList(input['registries']);
  const projects = stringList(input['projects']);
  const stores = stringList(input['stores']);
  if (
    typeof name !== 'string' ||
    roots === null ||
    roots.length === 0 ||
    registries === null ||
    projects === null ||
    stores === null
  ) {
    return null;
  }
  return { name, roots, registries, projects, stores };
}

/** Replace a leading `~/` with the home directory. */
export function expandHome(pattern: string, home: string): string {
  if (pattern === '~') {
    return home;
  }
  return pattern.startsWith('~/') ? `${home}/${pattern.slice(2)}` : pattern;
}

function safeHomeDir(): string {
  try {
    return homedir();
  } catch {
    return '';
  }
}

/** Apply a `DEPHAWK_MODE`-style override string, if it is a valid mode. */
export function applyModeOverride(policy: Policy, mode: string | undefined): Policy {
  const normalised = normalizeMode(mode);
  return normalised === undefined ? policy : { ...policy, mode: normalised };
}

function normalizePackagePolicy(input: unknown, home: string): PackagePolicy {
  if (!isRecord(input)) {
    return Object.create(null) as PackagePolicy;
  }
  // Null-prototype: a bucket that omits a capability must read as *absent*
  // (deny-by-default), never inherit `true` from a polluted `Object.prototype`.
  const policy = Object.create(null) as {
    net?: NetPolicy;
    fs?: FsPolicy;
    spawn?: boolean;
    native?: boolean;
    eval?: boolean;
    memory?: boolean;
    env?: EnvPolicy;
    flows?: FlowPolicy;
    via?: readonly string[];
  };

  const net = normalizeNet(input['net']);
  if (net !== undefined) {
    policy.net = net;
  }
  const fs = normalizeFs(input['fs'], home);
  if (fs !== undefined) {
    policy.fs = fs;
  }
  if (typeof input['spawn'] === 'boolean') {
    policy.spawn = input['spawn'];
  }
  if (typeof input['native'] === 'boolean') {
    policy.native = input['native'];
  }
  if (typeof input['eval'] === 'boolean') {
    policy.eval = input['eval'];
  }
  if (typeof input['memory'] === 'boolean') {
    policy.memory = input['memory'];
  }
  const env = normalizeEnv(input['env']);
  if (env !== undefined) {
    policy.env = env;
  }
  const flows = normalizeFlows(input['flows'], home);
  if (flows !== undefined) {
    policy.flows = flows;
  }
  const via = input['via'];
  if (Array.isArray(via)) {
    policy.via = via.filter((name): name is string => typeof name === 'string');
  }
  return policy;
}

function normalizeNet(input: unknown): NetPolicy | undefined {
  if (!isRecord(input)) {
    return undefined;
  }
  const net = Object.create(null) as { connect?: readonly string[]; listen?: boolean };
  const connect = asStringArray(input['connect']);
  if (connect !== undefined) {
    net.connect = connect;
  }
  if (typeof input['listen'] === 'boolean') {
    net.listen = input['listen'];
  }
  return net;
}

function normalizeFs(input: unknown, home: string): FsPolicy | undefined {
  if (!isRecord(input)) {
    return undefined;
  }
  const expand = (patterns: readonly string[]): readonly string[] =>
    patterns.map((pattern) => expandHome(pattern, home));

  const read = asStringArray(input['read']);
  const write = asStringArray(input['write']);
  const executable = asStringArray(input['executable']);
  const fs = Object.create(null) as {
    read?: readonly string[];
    write?: readonly string[];
    executable?: readonly string[];
  };
  if (read !== undefined) {
    fs.read = expand(read);
  }
  if (write !== undefined) {
    fs.write = expand(write);
  }
  if (executable !== undefined) {
    fs.executable = expand(executable);
  }
  return fs;
}

function normalizeEnv(input: unknown): EnvPolicy | undefined {
  if (typeof input === 'boolean') {
    return input;
  }
  return asStringArray(input);
}

/**
 * `flows`: source → destinations. A `file:~/…` source is expanded like an
 * `fs.read` pattern, so the entry `dephawk init` drafts works on every machine.
 * A value that is not a list of strings is dropped along with its key, which
 * leaves that source to the derived rule — never to "anywhere".
 */
function normalizeFlows(input: unknown, home: string): FlowPolicy | undefined {
  if (!isRecord(input)) {
    return undefined;
  }
  const flows = Object.create(null) as Record<string, readonly string[]>;
  for (const [source, value] of Object.entries(input)) {
    const destinations = asStringArray(value);
    if (source === '__proto__' || destinations === undefined) {
      continue;
    }
    const key = source.startsWith('file:')
      ? `file:${expandHome(source.slice(5), home)}`
      : source;
    flows[key] = destinations;
  }
  return flows;
}

function normalizeMode(input: unknown): Mode | undefined {
  return input === 'observe' || input === 'enforce' ? input : undefined;
}

function asStringArray(input: unknown): readonly string[] | undefined {
  if (!Array.isArray(input)) {
    return undefined;
  }
  return input.filter((item): item is string => typeof item === 'string');
}

function isRecord(input: unknown): input is Record<string, unknown> {
  return typeof input === 'object' && input !== null && !Array.isArray(input);
}
