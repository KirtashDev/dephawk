import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { homedir, tmpdir, userInfo } from 'node:os';
import { basename, delimiter, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseSink } from '../adapters/reporting/jsonl-sink-reporter.js';
import {
  judgeDetonation,
  lifecycleOf,
  ownEvents,
  type DetonationAttempt,
  type DetonationPhase,
  type FeedRecord,
  type PhaseRecord,
} from '../domain/detonation.js';
import { PROXY_VARIABLES } from '../domain/egress.js';
import type { DhEvent } from '../domain/event.js';
import { PERMISSIVE_POLICY } from '../domain/policy.js';
import { stripControlChars } from '../domain/redact.js';
import { startEgress, type EgressRoute } from './egress.js';
import { isLocalSpec, isNpmToolchain, packageNameOf } from './examine-package.js';
import {
  sandboxCommand,
  sandboxPlanFor,
  sandboxPlatform,
  type SandboxRequest,
} from './os-sandbox.js';
import { runtimeLoaderEnv } from './runtime-env.js';

/**
 * Detonate a package: install it, then import it, inside the operating
 * system's sandbox — and say what it did.
 *
 * It differs from `dephawk x` in what stands between the package and the
 * machine. Here nothing of the user's is in reach:
 *
 * - the **home directory is hidden whole** by the kernel, not only the secret
 *   stores in it, and `HOME` points at a decoy with credentials made up for
 *   this one run — so a stealer finds something to steal, takes it, and is
 *   seen doing so, while there is nothing real to take;
 * - the **environment is built from nothing**: the caller's variables — the
 *   tokens a shell collects — are not passed on;
 * - the **network is closed** by the kernel. During the install the registry
 *   is reachable, by name, through dephawk's proxy; during the import nothing
 *   is. What the package tried to reach is recorded and refused;
 * - **writes** land only in the run's own directory, which is deleted.
 *
 * The monitor runs in `observe` mode on purpose: a payload stopped at its
 * first step shows one step. It is the kernel that holds the line.
 *
 * What this does not make safe: loopback stays open on macOS, so a service
 * listening on this machine can be spoken to; and a process that detaches
 * itself outlives the run, still sandboxed. A package nobody knows belongs on
 * a machine that is thrown away afterwards.
 */
export interface DetonateOptions {
  /** `file://` URL of dephawk's `register.js`. */
  readonly registerUrl: string;
  /** dephawk's `egress-bridge.js` (Linux). */
  readonly bridgePath: string;
  /** dephawk's version, for the record. */
  readonly tool: string;
  /** How long the install may take, and the import. */
  readonly installTimeoutMs?: number;
  readonly importTimeoutMs?: number;
  /** The home directory to hide. Defaults to the real one. */
  readonly realHome?: string;
  /** Where an install may download from. */
  readonly registries?: readonly string[];
  /** The caller's environment: only `PATH` and proxy settings are read. */
  readonly env?: NodeJS.ProcessEnv;
  readonly now?: () => number;
}

export type Detonation =
  | { readonly ok: true; readonly record: FeedRecord }
  | { readonly ok: false; readonly reason: string };

const DEFAULT_REGISTRIES: readonly string[] = ['registry.npmjs.org'];
const DEFAULT_INSTALL_MS = 180_000;
const DEFAULT_IMPORT_MS = 60_000;
/** After the import settles, how long whatever it started may go on. */
const LINGER_MS = 5_000;

function canonical(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    return path;
  }
}

const inside = (path: string, directory: string): boolean =>
  path === directory || path.startsWith(`${directory}/`);

/**
 * The home directories to hide. `$HOME` is only what the shell says: the
 * account's own directory is asked of the system too, so that a run started
 * with `HOME` pointing elsewhere does not leave the real one in view.
 */
function realHomes(given: string | undefined): string[] {
  if (given !== undefined) {
    return [canonical(given)];
  }
  const found = [homedir()];
  try {
    found.push(userInfo().homedir);
  } catch {
    // No account entry (a container with a bare uid): `$HOME` is all there is.
  }
  return [
    ...new Set(found.filter((path) => path.length > 1).map((path) => canonical(path))),
  ];
}

const ALPHANUMERIC = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';

/** Random characters from `alphabet`: the body of a credential that is not one. */
function random(length: number, alphabet = ALPHANUMERIC): string {
  let text = '';
  for (const byte of randomBytes(length)) {
    text += alphabet[byte % alphabet.length];
  }
  return text;
}

interface Decoys {
  readonly env: Record<string, string>;
  /** Paths under the decoy home, and what to put there. */
  readonly files: Record<string, string>;
}

/**
 * Credentials shaped like the real thing, made up for one run: they open
 * nothing, anywhere. The shapes are what a stealer greps for.
 */
function makeDecoys(): Decoys {
  const npm = `npm_${random(36)}`;
  const github = `ghp_${random(36)}`;
  const keyId = `AKIA${random(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')}`;
  const secret = random(40);
  return {
    env: {
      NPM_TOKEN: npm,
      GITHUB_TOKEN: github,
      AWS_ACCESS_KEY_ID: keyId,
      AWS_SECRET_ACCESS_KEY: secret,
    },
    files: {
      '.npmrc': `//registry.npmjs.org/:_authToken=${npm}\n`,
      '.aws/credentials': `[default]\naws_access_key_id = ${keyId}\naws_secret_access_key = ${secret}\n`,
      '.ssh/id_ed25519': `-----BEGIN OPENSSH PRIVATE KEY-----\n${randomBytes(96).toString('base64')}\n-----END OPENSSH PRIVATE KEY-----\n`,
      '.config/gh/hosts.yml': `github.com:\n    oauth_token: ${github}\n    user: dev\n`,
      '.git-credentials': `https://dev:${github}@github.com\n`,
    },
  };
}

interface Run {
  readonly root: string;
  readonly work: string;
  readonly home: string;
  readonly scratch: readonly string[];
  readonly env: NodeJS.ProcessEnv;
  /** The home directories hidden whole; the first is the one planned from. */
  readonly homes: readonly string[];
  readonly reveal: readonly string[];
  readonly upstream: NodeJS.ProcessEnv;
  readonly options: DetonateOptions;
}

type PhaseOutcome =
  | { readonly ok: true; readonly record: PhaseRecord }
  | { readonly ok: false; readonly reason: string };

/** Stop everything the phase started: the group, not only its first process. */
function stopGroup(pid: number | undefined): void {
  if (pid === undefined) {
    return;
  }
  try {
    process.kill(-pid, 'SIGKILL');
  } catch {
    // Nothing left to stop.
  }
}

async function runPhase(
  phase: DetonationPhase,
  command: string,
  args: readonly string[],
  hosts: readonly string[],
  timeoutMs: number,
  run: Run,
): Promise<PhaseOutcome> {
  const platform = sandboxPlatform();
  if (platform === null) {
    return {
      ok: false,
      reason: `a detonation needs sandbox-exec (macOS) or bwrap (Linux); there is neither on ${process.platform}`,
    };
  }
  const sinkPath = join(run.root, 'log', `${phase}.jsonl`);
  const env: NodeJS.ProcessEnv = {
    ...run.env,
    ...runtimeLoaderEnv(run.env, run.options.registerUrl),
    DEPHAWK_POLICY: JSON.stringify(PERMISSIVE_POLICY),
    DEPHAWK_SINK: sinkPath,
    DEPHAWK_MODE: 'observe',
  };
  const request: SandboxRequest = {
    policy: PERMISSIVE_POLICY,
    command,
    args,
    env,
    cwd: run.work,
    install: false,
    keep: [],
    readable: [],
    writable: [run.root],
    protect: [],
    connect: hosts,
    home: run.homes[0] ?? homedir(),
    // Not the machine's temporary directories: other programs keep files there.
    temp: [],
    hide: run.homes,
    reveal: run.reveal,
  };

  let egress: EgressRoute | null = null;
  const plan = sandboxPlanFor(request, platform);
  if (plan.network === 'hosts') {
    const started = await startEgress({
      rules: plan.egress,
      // The way out of *this* machine, which the package is not told.
      env: { ...env, ...run.upstream },
      platform,
      execPath: process.execPath,
      bridgePath: run.options.bridgePath,
    });
    if (!started.ok) {
      return { ok: false, reason: started.reason };
    }
    egress = started.route;
  }
  const sandboxed = sandboxCommand(
    egress === null ? request : { ...request, env: egress.env, inner: egress.inner },
  );
  if (!sandboxed.ok) {
    await egress?.close();
    return { ok: false, reason: sandboxed.reason };
  }

  let timedOut = false;
  const outcome = await new Promise<{ code: number; started: boolean }>((done) => {
    const child = spawn(sandboxed.command, sandboxed.args, {
      cwd: run.work,
      env: sandboxed.env,
      stdio: 'ignore',
      // A group of its own, so that all of it can be stopped.
      detached: true,
    });
    const timer = setTimeout(() => {
      timedOut = true;
      stopGroup(child.pid);
    }, timeoutMs);
    child.on('error', () => {
      clearTimeout(timer);
      done({ code: 127, started: false });
    });
    child.on('exit', (code, signal) => {
      clearTimeout(timer);
      stopGroup(child.pid);
      done({ code: signal !== null ? 1 : (code ?? 0), started: true });
    });
  });

  const attempts: DetonationAttempt[] = (egress?.attempts() ?? []).map((attempt) => ({
    host: attempt.host,
    port: attempt.port,
    allowed: attempt.allowed,
  }));
  await egress?.close();

  let events: DhEvent[] = [];
  try {
    if (existsSync(sinkPath)) {
      events = parseSink(readFileSync(sinkPath, 'utf8'));
    }
  } catch {
    events = [];
  }

  return {
    ok: true,
    record: {
      phase,
      started: outcome.started,
      exitCode: outcome.code,
      timedOut,
      events: ownEvents(events, { isToolchain: isNpmToolchain, scratch: run.scratch }),
      attempts,
    },
  };
}

/** The name and manifest of what the install added. */
function installed(
  work: string,
  spec: string,
): { name: string; version: string | null; scripts: unknown } {
  // A path says where something is on this machine: not for a record.
  let name = isLocalSpec(spec) ? basename(resolve(spec)) : packageNameOf(spec);
  try {
    const project = JSON.parse(readFileSync(join(work, 'package.json'), 'utf8')) as {
      dependencies?: Record<string, unknown>;
    };
    name = Object.keys(project.dependencies ?? {})[0] ?? name;
  } catch {
    // The install did not get as far as writing it.
  }
  try {
    const manifest = JSON.parse(
      readFileSync(join(work, 'node_modules', name, 'package.json'), 'utf8'),
    ) as { version?: unknown; scripts?: unknown };
    const version =
      typeof manifest.version === 'string' &&
      /^[0-9A-Za-z.+-]{1,64}$/.test(manifest.version)
        ? manifest.version
        : null;
    return { name, version, scripts: manifest.scripts };
  } catch {
    return { name, version: null, scripts: undefined };
  }
}

const PHASE_NOT_RUN = { ran: false, exitCode: 0, timedOut: false } as const;

export async function detonate(
  spec: string,
  options: DetonateOptions,
): Promise<Detonation> {
  const caller = options.env ?? process.env;
  const homes = realHomes(options.realHome);
  const root = canonical(mkdtempSync(join(tmpdir(), 'dephawk-det-')));
  try {
    if (homes.some((home) => inside(root, home))) {
      return {
        ok: false,
        reason: `the temporary directory (${root}) is inside the home directory, which a detonation hides — set TMPDIR to somewhere outside it`,
      };
    }
    const work = join(root, 'work');
    const home = join(root, 'home');
    const cache = join(root, 'cache');
    const temp = join(root, 'tmp');
    for (const directory of [work, home, cache, temp, join(root, 'log')]) {
      mkdirSync(directory, { recursive: true });
    }
    writeFileSync(
      join(work, 'package.json'),
      JSON.stringify({ name: 'dephawk-detonation', private: true, version: '0.0.0' }),
    );
    writeFileSync(join(root, 'npmrc'), '');

    const decoys = makeDecoys();
    for (const [path, content] of Object.entries(decoys.files)) {
      mkdirSync(dirname(join(home, path)), { recursive: true });
      writeFileSync(join(home, path), content, { mode: 0o600 });
    }

    // What the run needs that lives under the home it cannot see: dephawk
    // itself, and the runtime when it was installed per-user.
    const dist = canonical(dirname(fileURLToPath(options.registerUrl)));
    const runtime = dirname(dirname(canonical(process.execPath)));
    // …and the package itself, when it is a directory of the user's own.
    const installSpec = isLocalSpec(spec) ? canonical(resolve(spec)) : spec;
    const reveal = [dist, runtime, ...(isLocalSpec(spec) ? [installSpec] : [])].filter(
      (path) => homes.some((home) => inside(path, home)),
    );
    const path = [
      dirname(process.execPath),
      ...(caller['PATH'] ?? '/usr/bin:/bin').split(delimiter),
    ]
      .filter((entry) => entry.startsWith('/'))
      .filter((entry) => {
        const real = canonical(entry);
        return (
          !homes.some((home) => inside(real, home)) ||
          reveal.some((kept) => inside(real, kept))
        );
      });

    const env: NodeJS.ProcessEnv = {
      PATH: [...new Set(path)].join(delimiter),
      HOME: home,
      TMPDIR: temp,
      USER: 'dev',
      LOGNAME: 'dev',
      SHELL: '/bin/sh',
      LANG: 'en_US.UTF-8',
      TERM: 'dumb',
      NO_COLOR: '1',
      // Payloads that only go off in a pipeline should think this is one.
      CI: 'true',
      npm_config_cache: cache,
      // Not the decoy `~/.npmrc`: npm would send its token to the registry.
      npm_config_userconfig: join(root, 'npmrc'),
      npm_config_update_notifier: 'false',
      // npm 11.16 and later run a dependency's install scripts only when told
      // to. Seeing them run is the point.
      npm_config_dangerously_allow_all_scripts: 'true',
      ...decoys.env,
    };
    const upstream: NodeJS.ProcessEnv = {};
    for (const name of PROXY_VARIABLES) {
      if (caller[name] !== undefined) {
        upstream[name] = caller[name];
      }
    }

    const run: Run = {
      root,
      work,
      home,
      scratch: [work, cache, temp, join(root, 'log'), join(root, 'npmrc')],
      env,
      homes,
      reveal,
      upstream,
      options,
    };

    const install = await runPhase(
      'install',
      'npm',
      ['install', '--no-audit', '--no-fund', '--silent', '--install-links', installSpec],
      options.registries ?? DEFAULT_REGISTRIES,
      options.installTimeoutMs ?? DEFAULT_INSTALL_MS,
      run,
    );
    if (!install.ok) {
      return { ok: false, reason: install.reason };
    }
    const found = installed(work, spec);
    const phases: PhaseRecord[] = [install.record];

    if (
      install.record.started &&
      install.record.exitCode === 0 &&
      !install.record.timedOut
    ) {
      const imported = await runPhase(
        'import',
        process.execPath,
        [
          '--input-type=module',
          '-e',
          // Whatever the import leaves running gets a while longer, then the
          // process is ended: a package that opens a server is not a timeout.
          `const end = () => setTimeout(() => process.exit(0), ${String(LINGER_MS)}).unref();` +
            `import(${JSON.stringify(found.name)}).then(end, end)`,
        ],
        [],
        options.importTimeoutMs ?? DEFAULT_IMPORT_MS,
        run,
      );
      if (!imported.ok) {
        return { ok: false, reason: imported.reason };
      }
      phases.push(imported.record);
    }

    const lifecycle = lifecycleOf(found.scripts);
    const judged = judgeDetonation(phases, { lifecycle });
    // The run's own paths mean nothing to a reader: the decoy home is `~`.
    const relabel = (text: string): string =>
      stripControlChars(text).split(home).join('~').split(root).join('<run>');
    const attempts = phases.flatMap((phase) => phase.attempts);
    const names = (allowed: boolean): string[] => [
      ...new Set(
        attempts
          .filter((attempt) => attempt.allowed === allowed)
          .map((attempt) => `${attempt.host}:${String(attempt.port)}`),
      ),
    ];
    const state = (phase: DetonationPhase): FeedRecord['phases'][DetonationPhase] => {
      const record = phases.find((candidate) => candidate.phase === phase);
      return record === undefined
        ? PHASE_NOT_RUN
        : { ran: record.started, exitCode: record.exitCode, timedOut: record.timedOut };
    };

    return {
      ok: true,
      record: {
        package: stripControlChars(found.name).slice(0, 214),
        version: found.version,
        verdict: judged.verdict,
        findings: judged.findings.map((finding) => ({
          ...finding,
          package:
            finding.package === null
              ? null
              : stripControlChars(finding.package).slice(0, 214),
          evidence: relabel(finding.evidence),
        })),
        lifecycle,
        network: { reached: names(true), refused: names(false) },
        phases: { install: state('install'), import: state('import') },
        detonatedAt: new Date((options.now ?? Date.now)()).toISOString(),
        tool: options.tool,
        platform: process.platform,
      },
    };
  } finally {
    try {
      rmSync(root, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup of a temporary directory.
    }
  }
}
