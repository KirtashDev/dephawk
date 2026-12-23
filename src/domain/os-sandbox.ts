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
  /** `loopback`: no connection leaves the machine. */
  readonly network: 'open' | 'loopback';
  /** Paths nothing in the tree may read, write or connect to. */
  readonly hidden: readonly string[];
  /** macOS: also refuse the service that hands out keychain items. */
  readonly keychain: boolean;
  /** The only places that may be written; `null` when writes are not confined. */
  readonly writable: readonly string[] | null;
  /** Never writable, wherever they are: the policy file, the baseline. */
  readonly readOnly: readonly string[];
  readonly leftOpen: readonly LeftOpen[];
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
  /** Files to hold read-only: dephawk's own policy file and baseline. */
  readonly protect?: readonly string[];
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

/** Whether a path pattern reaches `store`: covers it, or names something in it. */
function touches(pattern: string, store: string): boolean {
  return pathMatches(store, pattern) || inside(trimSlash(anchorOf(pattern)), store);
}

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

/**
 * The directory a write pattern stands for, or `null` when it is no particular
 * place (`*`, a relative pattern): a sandbox needs a directory to open.
 */
function writeRoot(pattern: string): string | null {
  if (!pattern.startsWith('/')) {
    return null;
  }
  if (!pattern.endsWith('*')) {
    return trimSlash(pattern);
  }
  const prefix = pattern.slice(0, -1);
  // `/a/b/*` is the directory `/a/b`; `/a/b*` is everything beside `b`.
  const directory = prefix.endsWith('/')
    ? trimSlash(prefix)
    : prefix.slice(0, prefix.lastIndexOf('/'));
  return directory.length === 0 ? null : directory;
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
  for (const store of stores) {
    const wanted = asked.find((path) => inside(path, store) || inside(store, path));
    const granted = rules.find(([, rule]) =>
      (rule.fs?.read ?? []).some((pattern) => touches(pattern, store)),
    );
    if (wanted === undefined && granted === undefined) {
      hidden.push(store);
      continue;
    }
    leftOpen.push({
      what: store,
      because: wanted !== undefined ? '--sandbox-read' : `${granted![0]} is granted it`,
    });
    if (store === under(home, KEYCHAIN_STORE)) {
      keychain = false;
    }
  }

  // --- network -------------------------------------------------------------
  let network: SandboxPlan['network'] = 'loopback';
  const connects = rules.find(([, rule]) => (rule.net?.connect ?? []).length > 0);
  if (keep.includes('network')) {
    network = 'open';
    leftOpen.push({ what: 'the network', because: '--sandbox-keep network' });
  } else if (connects !== undefined) {
    network = 'open';
    leftOpen.push({
      what: 'the network',
      because: `${connects[0]} is granted connections`,
    });
  } else if (inputs.install === true) {
    network = 'open';
    leftOpen.push({ what: 'the network', because: 'an install downloads' });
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
      const root = writeRoot(pattern);
      if (root === null || root === '/') {
        writable = null;
        leftOpen.push({ what: 'writes', because: `${name} is granted writes anywhere` });
      } else {
        writable.push(root);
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
    hidden,
    keychain,
    writable,
    readOnly: [...new Set((inputs.protect ?? []).map(trimSlash))],
    leftOpen,
  };
}
