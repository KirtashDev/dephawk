import { hostPattern, type EgressRules } from './egress.js';
import { pathMatches } from './path-glob.js';
import type { PackagePolicy, Policy } from './policy.js';

/**
 * What an operating-system sandbox around the monitored process tree should
 * allow, worked out from the policy.
 *
 * dephawk decides per package, from inside the process, and that is also its
 * limit: native code, a spawned binary, and any route its hooks do not cover
 * are below it. A kernel sandbox has the opposite shape — it cannot tell one
 * package from another, and nothing in the process gets around it. So the
 * sandbox is given the *ceiling* of the policy: whatever no package is granted
 * is taken away from the whole tree, by the kernel.
 *
 * Three things are decided here, and nothing about how they are enforced:
 *
 * - **secrets** — the places credentials live are made unreadable, unless the
 *   policy grants one to some package;
 * - **network** — nothing but loopback, unless the policy grants a connection
 *   to some package;
 * - **writes** — only the project, temporary directories and what the policy
 *   grants.
 *
 * This is pure: paths in, a plan out. The adapters turn the plan into a
 * Seatbelt profile (macOS) or a bubblewrap command line (Linux).
 */
export const SANDBOX_KEEPABLE = ['network', 'writes'] as const;
export type SandboxKeep = (typeof SANDBOX_KEEPABLE)[number];

export function isSandboxKeep(value: string): value is SandboxKeep {
  return (SANDBOX_KEEPABLE as readonly string[]).includes(value);
}

export type SandboxPlatform = 'darwin' | 'linux';

/** Something left open that would otherwise have been closed, and why. */
export interface LeftOpen {
  readonly what: string;
  readonly because: string;
}

export interface SandboxPlan {
  /**
   * `loopback`: no connection leaves the machine. `hosts`: none does either,
   * except through dephawk's proxy, which reaches only {@link egress}.
   */
  readonly network: 'open' | 'loopback' | 'hosts';
  /** What the proxy lets through when `network` is `hosts`. */
  readonly egress: EgressRules;
  /** Paths nothing in the tree may read, write or connect to. */
  readonly hidden: readonly string[];
  /**
   * Paths *inside* a hidden store that stay readable: what a grant named
   * there, and no more of the store than that.
   */
  readonly revealed: readonly string[];
  /** macOS: also refuse the service that hands out keychain items. */
  readonly keychain: boolean;
  /** The only places that may be written; `null` when writes are not confined. */
  readonly writable: readonly string[] | null;
  /** Never writable, wherever they are: the policy file, the baseline. */
  readonly readOnly: readonly string[];
  readonly leftOpen: readonly LeftOpen[];
  /** Grants the kernel could not be given exactly, and what it was given. */
  readonly narrowed: readonly LeftOpen[];
}

export interface SandboxInputs {
  readonly policy: Policy;
  readonly platform: SandboxPlatform;
  /** The user's home directory. */
  readonly home: string;
  /** The project: where the command runs. */
  readonly cwd: string;
  /** Temporary directories. */
  readonly temp: readonly string[];
  readonly uid?: number;
  /** The environment the command will run with. */
  readonly env?: Readonly<Record<string, string | undefined>>;
  /** `dephawk guard`: the command is a package manager installing. */
  readonly install?: boolean;
  /** `--sandbox-keep`. */
  readonly keep?: readonly SandboxKeep[];
  /** `--sandbox-read`: secret stores the application itself needs. */
  readonly readable?: readonly string[];
  /** `--sandbox-write`: more places the application itself writes. */
  readonly writable?: readonly string[];
  /** `--sandbox-connect`: hosts the application itself reaches. */
  readonly connect?: readonly string[];
  /** `--sandbox-connect host=address`: hosts reached at a fixed address. */
  readonly pins?: Readonly<Record<string, string>>;
  /** The hosts an install downloads from (see `registryHosts`). */
  readonly registries?: readonly string[];
  /** Files to hold read-only: dephawk's own policy file and baseline. */
  readonly protect?: readonly string[];
  /**
   * More paths nothing in the tree may read — a detonation hides the whole
   * home directory, not only the stores in it.
   */
  readonly hide?: readonly string[];
  /** Paths inside those that stay readable: the runtime, dephawk itself. */
  readonly reveal?: readonly string[];
}

/**
 * Where credentials live, relative to the home directory. Each is hidden
 * whole: a directory, a file, or a socket.
 */
export const SECRET_STORES: readonly string[] = [
  // keys and cloud credentials
  '.ssh',
  '.aws',
  '.azure',
  '.gnupg',
  '.config/gcloud',
  '.kube',
  '.docker',
  '.colima',
  '.config/gh',
  '.terraform.d',
  '.oci',
  '.config/doctl',
  '.config/op',
  '.config/heroku',
  '.config/netlify',
  '.config/configstore',
  '.config/.wrangler',
  '.wrangler',
  '.fly',
  '.local/share/com.vercel.cli',
  'Library/Application Support/com.vercel.cli',
  'Library/Preferences/netlify',
  '.cargo/credentials',
  '.cargo/credentials.toml',
  '.gem/credentials',
  '.m2/settings.xml',
  '.m2/settings-security.xml',
  '.gradle/gradle.properties',
  '.composer/auth.json',
  '.config/composer/auth.json',
  // tokens in dotfiles
  '.npmrc',
  '.yarnrc.yml',
  '.netrc',
  '.pypirc',
  '.pgpass',
  '.my.cnf',
  '.vault-token',
  '.git-credentials',
  '.config/git/credentials',
  // keychains and keyrings
  'Library/Keychains',
  '.local/share/keyrings',
  '.password-store',
  // wallets
  '.ethereum/keystore',
  '.electrum/wallets',
  '.monero',
  '.config/solana',
  '.near-credentials',
  '.bitcoin',
  // browsers: cookies, saved logins, extension storage
  '.mozilla/firefox',
  '.config/google-chrome',
  '.config/chromium',
  '.config/BraveSoftware',
  '.config/microsoft-edge',
  'Library/Application Support/Firefox',
  'Library/Application Support/Google/Chrome',
  'Library/Application Support/BraveSoftware',
  'Library/Application Support/Microsoft Edge',
  'Library/Cookies',
  'Library/Safari',
  // AI assistants: their credentials, and the instructions they act on
  '.claude',
  '.claude.json',
  '.codex',
  '.cursor',
  '.windsurf',
  '.gemini',
  '.config/github-copilot',
  'Library/Application Support/Claude',
  // shell history: where pasted tokens end up
  '.bash_history',
  '.zsh_history',
  '.node_repl_history',
  '.psql_history',
  '.mysql_history',
];

/** The macOS keychain's own directory: hiding it also closes the service. */
const KEYCHAIN_STORE = 'Library/Keychains';

/** Where package managers keep what they download, relative to home. */
const INSTALL_CACHES: readonly string[] = [
  '.npm',
  '.cache',
  'Library/Caches',
  '.bun',
  '.pnpm-store',
  '.local/share/pnpm',
  '.local/state',
  'Library/pnpm',
  '.yarn',
  '.node-gyp',
  '.deno',
];

/** Environment variables that name a cache or store directory. */
const CACHE_VARIABLES: readonly string[] = [
  'npm_config_cache',
  'NPM_CONFIG_CACHE',
  'XDG_CACHE_HOME',
  'YARN_CACHE_FOLDER',
  'PNPM_HOME',
  'BUN_INSTALL',
  'DENO_DIR',
];

const trimSlash = (path: string): string =>
  path.length > 1 ? path.replace(/\/+$/, '') : path;

const under = (home: string, relative: string): string =>
  `${trimSlash(home)}/${relative}`;

/** Whether `path` is `directory` or somewhere inside it. */
function inside(path: string, directory: string): boolean {
  const base = trimSlash(directory);
  return path === base || path.startsWith(`${base}/`);
}

/** A pattern with its trailing `*` taken off: what it is anchored to. */
const anchorOf = (pattern: string): string =>
  pattern.endsWith('*') ? pattern.slice(0, -1) : pattern;

function everyRule(policy: Policy): [string, PackagePolicy][] {
  return [['every package', policy.default], ...Object.entries(policy.packages)];
}

function socketStores(inputs: SandboxInputs): string[] {
  const stores: string[] = [];
  const agent = inputs.env?.['SSH_AUTH_SOCK'];
  if (agent !== undefined && agent.startsWith('/')) {
    stores.push(agent);
  }
  stores.push('/var/run/docker.sock', '/run/docker.sock', '/run/podman/podman.sock');
  if (inputs.platform === 'linux' && inputs.uid !== undefined) {
    const runtime = `/run/user/${String(inputs.uid)}`;
    // The agents that sign and decrypt, and the bus the keyring answers on.
    stores.push(
      `${runtime}/keyring`,
      `${runtime}/gnupg`,
      `${runtime}/bus`,
      `${runtime}/docker.sock`,
      `${runtime}/podman`,
    );
  }
  return stores;
}

/** `/a/b*`: a prefix of a *name*, which matches `/a/bc` as well as `/a/b`. */
const isNamePrefix = (pattern: string): boolean =>
  pattern.length > 1 && pattern.endsWith('*') && !pattern.endsWith('/*');

interface WriteRoot {
  /** The path to open, or `null` when the pattern names no place to open. */
  readonly path: string | null;
  /** The pattern matches everything: writes cannot be confined. */
  readonly anywhere: boolean;
  /** Said when what is opened is not exactly what the pattern covers. */
  readonly note?: string;
}

/**
 * What a write pattern asks the sandbox to open.
 *
 * A sandbox is given paths, and `/srv/cache/tmp-*` is the start of a name. The
 * directory it is in is opened instead, and the notice says so — except when
 * that directory is the home directory or above it: `~/.npm*` must never be
 * the reason every dotfile in `~` became writable. There, only the name
 * itself is opened.
 */
function writeRoot(pattern: string, home: string): WriteRoot {
  if (pattern === '*' || pattern === '/*' || pattern === '/') {
    return { path: null, anywhere: true };
  }
  if (!pattern.startsWith('/')) {
    // Matched against absolute paths, a relative pattern matches none.
    return { path: null, anywhere: false };
  }
  const anchor = trimSlash(anchorOf(pattern));
  if (anchor.length === 0 || anchor === '/') {
    return { path: null, anywhere: true };
  }
  if (!isNamePrefix(pattern)) {
    return { path: anchor, anywhere: false };
  }
  const directory = anchor.slice(0, anchor.lastIndexOf('/'));
  if (directory.length === 0 || inside(trimSlash(home), directory)) {
    return {
      path: anchor,
      anywhere: false,
      note: `only ${anchor} itself is writable — opening ${directory.length === 0 ? '/' : directory} for it would open far more than was granted`,
    };
  }
  return {
    path: directory,
    anywhere: false,
    note: `all of ${directory} is writable — a sandbox is given paths, not the start of a name`,
  };
}

/** What the sandbox should allow, given the policy and where things are. */
export function planSandbox(inputs: SandboxInputs): SandboxPlan {
  const { policy, home } = inputs;
  const keep = inputs.keep ?? [];
  const rules = everyRule(policy);
  const leftOpen: LeftOpen[] = [];

  // --- secrets -------------------------------------------------------------
  const asked = (inputs.readable ?? []).map(trimSlash);
  const hidden: string[] = [];
  let keychain = inputs.platform === 'darwin';
  const stores = [
    ...SECRET_STORES.map((store) => under(home, store)),
    ...socketStores(inputs),
  ];
  const revealed = new Set<string>();
  const narrowed: LeftOpen[] = [];
  for (const store of stores) {
    // Open whole: asked for, or covered by a grant.
    const wanted = asked.find((path) => inside(store, path));
    const granted = rules.find(([, rule]) =>
      (rule.fs?.read ?? []).some(
        (pattern) =>
          pathMatches(store, pattern) || trimSlash(anchorOf(pattern)) === store,
      ),
    );
    if (wanted !== undefined || granted !== undefined) {
      leftOpen.push({
        what: store,
        because: wanted !== undefined ? '--sandbox-read' : `${granted![0]} is granted it`,
      });
      if (store === under(home, KEYCHAIN_STORE)) {
        keychain = false;
      }
      continue;
    }
    hidden.push(store);
    // Open in part: a grant that names something inside the store opens that,
    // and leaves the rest of the store — the other keys, the other profile —
    // as hidden as it was.
    const reveal = (path: string, because: string): void => {
      if (path !== store && inside(path, store) && !revealed.has(path)) {
        revealed.add(path);
        leftOpen.push({ what: path, because });
      }
    };
    for (const path of asked) {
      reveal(path, '--sandbox-read');
    }
    for (const [name, rule] of rules) {
      for (const pattern of rule.fs?.read ?? []) {
        const anchor = trimSlash(anchorOf(pattern));
        if (anchor === store || !inside(anchor, store)) {
          continue;
        }
        reveal(anchor, `${name} is granted it`);
        if (isNamePrefix(pattern)) {
          narrowed.push({
            what: pattern,
            because: `${name}: only ${anchor} itself is opened — a sandbox is given paths, not the start of a name`,
          });
        }
      }
    }
  }

  for (const path of (inputs.hide ?? []).map(trimSlash)) {
    if (!hidden.includes(path)) {
      hidden.push(path);
    }
  }
  for (const path of (inputs.reveal ?? []).map(trimSlash)) {
    revealed.add(path);
  }

  // --- network -------------------------------------------------------------
  // Closed, unless something is granted a connection — and then open only to
  // the hosts that were granted, to everyone in the tree alike: the kernel
  // cannot tell one package from another, so what it enforces is the union.
  let network: SandboxPlan['network'] = 'loopback';
  const hosts = new Set<string>();
  const pins: Record<string, string> = Object.create(null) as Record<string, string>;
  if (keep.includes('network')) {
    network = 'open';
    leftOpen.push({ what: 'the network', because: '--sandbox-keep network' });
  } else {
    for (const [, rule] of rules) {
      for (const pattern of rule.net?.connect ?? []) {
        const host = hostPattern(pattern);
        if (host !== null) {
          hosts.add(host);
        }
      }
    }
    for (const pattern of inputs.connect ?? []) {
      const host = hostPattern(pattern);
      if (host !== null) {
        hosts.add(host);
      }
    }
    if (inputs.install === true) {
      for (const host of inputs.registries ?? []) {
        hosts.add(host);
      }
    }
    for (const [name, address] of Object.entries(inputs.pins ?? {})) {
      pins[name] = address;
    }
    if (hosts.size > 0 || Object.keys(pins).length > 0) {
      network = 'hosts';
    }
  }
  if (network === 'open' && inputs.platform === 'linux') {
    // Hidden by path are the sockets that are files. With the network shared,
    // the ones that are only names — the session bus, a keyring — still answer.
    leftOpen.push({
      what: 'abstract unix sockets (the session bus, a keyring daemon)',
      because: 'they are not files, and the network is shared',
    });
  }

  // --- writes --------------------------------------------------------------
  let writable: string[] | null = [inputs.cwd, ...inputs.temp].map(trimSlash);
  if (keep.includes('writes')) {
    writable = null;
    leftOpen.push({ what: 'writes', because: '--sandbox-keep writes' });
  }
  for (const [name, rule] of rules) {
    for (const pattern of rule.fs?.write ?? []) {
      if (writable === null) {
        break;
      }
      const root = writeRoot(pattern, home);
      if (root.anywhere) {
        writable = null;
        leftOpen.push({ what: 'writes', because: `${name} is granted writes anywhere` });
      } else if (root.path !== null) {
        writable.push(root.path);
        if (root.note !== undefined) {
          narrowed.push({ what: pattern, because: `${name}: ${root.note}` });
        }
      }
    }
  }
  if (writable !== null) {
    writable.push(...(inputs.writable ?? []).map(trimSlash));
    if (inputs.install === true) {
      writable.push(...INSTALL_CACHES.map((cache) => under(home, cache)));
      for (const variable of CACHE_VARIABLES) {
        const value = inputs.env?.[variable];
        if (value !== undefined && value.startsWith('/')) {
          writable.push(trimSlash(value));
        }
      }
    }
    writable = [...new Set(writable)];
  }

  return {
    network,
    egress: { hosts: [...hosts], pins },
    hidden,
    revealed: [...revealed],
    keychain,
    writable,
    readOnly: [...new Set((inputs.protect ?? []).map(trimSlash))],
    leftOpen,
    narrowed,
  };
}
