#!/usr/bin/env node
import {
  egressSummary,
  installRegistries,
  startEgress,
  type EgressRoute,
} from './composition/egress.js';
import {
  sandboxCommand,
  sandboxNotice,
  sandboxPlanFor,
  sandboxPlatform,
} from './composition/os-sandbox.js';
import { parseConnectList } from './domain/egress.js';
import { describeApart, setApart, type InstallerProfile } from './domain/installer.js';
import { installerProfile } from './composition/installer.js';
import {
  isSandboxKeep,
  SANDBOX_KEEPABLE,
  type SandboxKeep,
} from './domain/os-sandbox.js';
import {
  checkAdvisories,
  privateRegistriesHere,
  readLockfiles,
  type AdvisoryMode,
} from './composition/advisory-gate.js';
import { addedPackages, type LockedPackage } from './domain/lockfile.js';
import { spawn } from 'node:child_process';
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { createRegistry } from './adapters/registry/npm-registry.js';
import { detonate } from './composition/detonate.js';
import { feedCommand } from './composition/feed.js';
import { homedir, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import type { DhEvent } from './domain/event.js';
import {
  describeFailure,
  failsThreshold,
  isFailureThreshold,
  FAILURE_THRESHOLDS,
  type FailureThreshold,
} from './domain/failure-threshold.js';
import {
  diffBaseline,
  parseBaseline,
  recordBaseline,
  serializeBaseline,
  type BaselineDiff,
} from './domain/behaviour-baseline.js';
import { draftPolicy } from './domain/policy-draft.js';
import {
  SEALABLE,
  SEALED_LABEL,
  isSealable,
  processCeiling,
  type ProcessCeiling,
  type Sealable,
} from './domain/process-ceiling.js';
import {
  NODE_PERMISSION_SINCE,
  nodePermissionFlags,
  probeNodeVersion,
  runtimeName,
  withDenoCeiling,
} from './composition/harden.js';
import { PERMISSIVE_POLICY, type Policy, type Mode } from './domain/policy.js';
import { DEPHAWK_CONFIG_BASENAMES } from './domain/protected-path.js';
import {
  ConfigLoadError,
  FileConfigPolicyLoader,
} from './adapters/config/policy-loader.js';
import { renderConfig, type ConfigFormat } from './adapters/config/render-config.js';
import { shouldColor } from './adapters/reporting/ansi.js';
import { formatBaselineDiff } from './adapters/reporting/baseline-format.js';
import { ConsoleReporter } from './adapters/reporting/console-reporter.js';
import { HtmlReporter } from './adapters/reporting/html-reporter.js';
import { SarifReporter } from './adapters/reporting/sarif-reporter.js';
import { parseSink } from './adapters/reporting/jsonl-sink-reporter.js';
import { startMcpServer } from './adapters/mcp/server.js';
import { severityOf } from './adapters/reporting/report-model.js';
import { examinePackage } from './composition/examine-package.js';
import { runtimeLoaderEnv, withDenoPreload } from './composition/runtime-env.js';
import {
  detectDnsTunnels,
  detectExfilChains,
  detectHostBeacons,
  detectTechnique,
} from './domain/threat.js';
import {
  AGENTS,
  decideHook,
  detectAgent,
  hookCommandFor,
  parseAgents,
  renderHookOutput,
  withAgentHook,
} from './adapters/agent-hook/hook.js';
import type { AgentKind, HookPayload } from './adapters/agent-hook/hook.js';

/** The runtimes `dephawk doctor <runtime>` can re-run itself under. */
const DOCTOR_RUNTIMES: Readonly<Record<string, readonly string[]>> = {
  node: ['node'],
  bun: ['bun'],
  deno: ['deno', 'run', '-A'],
};

/**
 * `dephawk doctor` — install every interceptor and report what took.
 *
 * The answer to "what does dephawk actually hook here?" used to be a table in
 * the README, written by hand and true of Node. This asks the runtime itself:
 * it builds the same monitor `--import dephawk/register` builds, starts it, and
 * prints each interceptor's surfaces — including the members this runtime does
 * not have, which is the honest half of a coverage claim.
 *
 * With a runtime name it re-runs this same CLI under that runtime, so the
 * report describes Bun or Deno rather than the Node that launched it.
 */
async function doctorSubcommand(argv: readonly string[]): Promise<number> {
  const json = argv.includes('--json');
  const runtime = argv.find((arg) => !arg.startsWith('-'));
  if (runtime !== undefined) {
    const launcher = DOCTOR_RUNTIMES[runtime];
    if (launcher === undefined) {
      process.stderr.write('usage: dephawk doctor [node|bun|deno] [--json]\n');
      return 1;
    }
    const [command, ...prefix] = launcher as [string, ...string[]];
    const self = fileURLToPath(import.meta.url);
    return new Promise<number>((done) => {
      const child = spawn(
        command,
        [...prefix, self, 'doctor', ...(json ? ['--json'] : [])],
        { stdio: 'inherit' },
      );
      child.on('error', (error) => {
        process.stderr.write(`dephawk: cannot run ${command}: ${error.message}\n`);
        done(1);
      });
      child.on('exit', (code) => done(code ?? 1));
    });
  }

  // Loaded here rather than at the top: the interceptor modules reach for a
  // dozen built-ins as they evaluate, which no other subcommand needs.
  const { buildMonitor } = await import('./composition/build-monitor.js');
  const { buildDoctorReport, formatDoctorReport } =
    await import('./adapters/reporting/doctor-format.js');
  const monitor = buildMonitor({ policy: PERMISSIVE_POLICY, reporters: [] });
  monitor.start();
  let health;
  try {
    health = monitor.health();
  } finally {
    monitor.stop();
  }
  const versions = process.versions as Record<string, string | undefined>;
  const name =
    versions['bun'] !== undefined
      ? 'bun'
      : versions['deno'] !== undefined
        ? 'deno'
        : 'node';
  const report = buildDoctorReport(health, {
    name,
    version: versions[name] ?? process.version,
    platform: `${process.platform} ${process.arch}`,
  });
  process.stdout.write(
    json ? `${JSON.stringify(report, null, 2)}\n` : formatDoctorReport(report),
  );
  return report.totals.failed > 0 ? 1 : 0;
}

/** Exit code when findings meet the `--fail-on` threshold. */
const FINDINGS_EXIT_CODE = 2;
/** Exit code when `--advisories` refuses: known malware, or a feed `strict` could not ask. */
const ADVISORY_EXIT_CODE = 3;

const USAGE = `🦅 dephawk — watch what your dependencies do at runtime

Usage:
  dephawk run   [options] <command> [args...]
  dephawk guard [options] <command> [args...]
  dephawk init  [--out <path>] [--force] <command> [args...]
  dephawk x     <package>[@version] [--enforce] [--json]
  dephawk feed  <package>... | --recent <n> | --since <seq>   (experimental)
  dephawk doctor [node|bun|deno] [--json]
  dephawk mcp

Commands:
  run     Monitor a command (e.g. your app or test run) and everything it
          spawns, then print ONE aggregated report.
  guard   The same, framed for an install (e.g. \`npm ci\`): it covers the
          dependency lifecycle scripts (pre/post-install) that run before your
          own code ever executes, which is where many real attacks fire.
  init    Watch a run and write the policy that would have let it pass, so you
          have something to edit instead of a blank file. It grants what it
          SAW — read the result before trusting it.
  x       Install a package in a throwaway sandbox, run it under dephawk, and
          report what it actually does — a one-shot audit of a single package
          (e.g. \`npx dephawk x some-suspicious-pkg\`).
  feed    Detonate packages — install and import each inside the OS sandbox,
          with decoy credentials and no way out — and say what each one did.
          With --recent or --since it reads what the npm registry says was
          just published. \`dephawk feed --help\` for the rest.
  doctor  Install every interceptor in this runtime (or the one you name) and
          say what was hooked, what the runtime does not have, and what failed.
          Exits 1 if any interceptor failed to install.
  mcp     Run as an MCP server (stdio) so an AI coding agent can ask dephawk to
          audit what a command's dependencies do at runtime. Add it with
          \`claude mcp add dephawk -- npx -y dephawk mcp\`.
  hooks   \`dephawk hooks install [--global] [--agent claude,cursor,gemini,codex|all]\`
          wires a guardrail into your AI coding agent so it routes
          \`npm install\`/\`ci\` (and pnpm/yarn/bun) through dephawk.
          Default agent: claude.

Modes:
  --observe (default)    record only, block nothing
  --enforce              block anything not permitted by policy
  (or set DEPHAWK_MODE=observe|enforce)

Options:
  --config <path>        policy file (default: dephawk.config.{js,mjs,cjs})
  --fail-on <level>      exit ${String(FINDINGS_EXIT_CODE)} when findings reach <level>:
                           none       never (default)
                           blocked    a call was actually prevented
                           violation  policy denied a call, blocked or not
                           sensitive  anything sensitive was touched
                           new        --replay found behaviour the baseline
                                      did not have
  --sarif <path>         also write SARIF 2.1.0 for GitHub code scanning
  --harden               also turn on the runtime's own permission system
                         (Node 22.13+, Deno) for what your policy grants to no
                         package: child processes and workers, native addons
                         and WASI, the inspector. Applies to the whole
                         process, your own code included
  --harden-keep <list>   with --harden, classes your own code needs:
                         spawn, native, inspector (comma-separated)
  --sandbox              also confine the whole process tree with the operating
                         system's sandbox (sandbox-exec on macOS, bwrap on
                         Linux), set from your policy: credential stores hidden,
                         no network but loopback, writes only to the project
                         and temp — each unless some package is granted it.
                         Hosts granted with net.connect are the only ones
                         reachable, for the whole tree, through a proxy dephawk
                         runs outside the sandbox (an install also reaches its
                         registries). Enforced by the kernel, so it holds
                         against native code and spawned programs too
  --sandbox-keep <list>  with --sandbox, what your own code needs left open:
                         network, writes (comma-separated)
  --sandbox-read <paths> credential stores your own code reads, e.g. ~/.aws
  --sandbox-write <paths>
                         more places your own code writes
  --sandbox-connect <hosts>
                         hosts your own code reaches, as net.connect writes
                         them (api.example.com, *.example.com), or host=address
                         to reach a host at a fixed address
  --advisories           before running, look every package in the lockfile up
                         in the OpenSSF malware advisories (osv.dev) and refuse
                         to run if one is listed; after, check what the install
                         added. Sends package names and versions to that
                         service — nothing else — and is off unless asked for.
                         --advisories=strict also refuses when the service
                         cannot be reached (or DEPHAWK_ADVISORIES=1|strict)
  --advisories-url <url> ask an OSV-compatible API of your own instead
  --advisories-private <list>
                         scopes and names never sent, e.g. @acme,internal-tool.
                         Packages the lockfile resolves from a registry other
                         than the public one are never sent either
  --record <path>        write what this run did, to diff against later
  --replay <path>        report what changed since that recording
  --out <path>           where \`init\` writes the policy (default:
                         dephawk.config.js)
  --force                let \`init\` overwrite an existing policy file
  --show-installer       with \`guard\`, or \`run\` of a package manager (npm
                         test): list the package manager's own calls
                         (its settings, its registry, the files it unpacks)
                         with the rest, instead of counting them in one line
  --strict-installer     with the same: give the package manager nothing for
                         being the package manager — its own calls need a grant
                         in your policy like any other package's. With \`init\`:
                         draft those grants too

Exit codes:
  0   clean, or below the --fail-on level
  ${String(FINDINGS_EXIT_CODE)}   findings reached --fail-on
  ${String(ADVISORY_EXIT_CODE)}   --advisories found known malware, or =strict could not ask
  *   the command's own exit code, when it failed (that comes first)

Config:
  Looks for dephawk.config.{js,mjs,cjs} in the current directory,
  or pass --config <path>, or set DEPHAWK_CONFIG=<path>.

Examples:
  dephawk run npm test
  dephawk guard npm ci
  dephawk init npm test
  dephawk run --fail-on violation --sarif dephawk.sarif npm test
  dephawk run --record .dephawk/baseline.json npm test
  dephawk run --replay .dephawk/baseline.json --fail-on new npm test
  DEPHAWK_MODE=enforce dephawk guard npm install
  dephawk guard --advisories npm ci
`;

const CONFIG_NAMES = DEPHAWK_CONFIG_BASENAMES;

export async function run(argv: readonly string[]): Promise<number> {
  const subcommand = argv[0];
  if (subcommand === '--help' || subcommand === '-h') {
    process.stdout.write(USAGE);
    return 0;
  }
  if (subcommand === 'mcp') {
    // Serve dephawk to an AI coding agent over the MCP stdio transport. stdout is
    // the protocol channel, so nothing else may write to it.
    const registerUrl = new URL('./register.js', import.meta.url).href;
    await startMcpServer({ version: toolVersion(), registerUrl });
    return 0;
  }
  if (subcommand === 'x') {
    return examineSubcommand(argv.slice(1));
  }
  if (subcommand === 'feed') {
    return feedSubcommand(argv.slice(1));
  }
  if (subcommand === 'doctor') {
    return doctorSubcommand(argv.slice(1));
  }
  if (subcommand === 'hook') {
    return hookSubcommand(argv.slice(1));
  }
  if (subcommand === 'hooks') {
    return hooksSubcommand(argv.slice(1));
  }
  if (subcommand !== 'run' && subcommand !== 'guard' && subcommand !== 'init') {
    process.stderr.write(USAGE);
    return 1;
  }

  const parsed = parseArgs(argv.slice(1));
  if (parsed === null) {
    return 1;
  }
  const { command, commandArgs, configOverride, modeOverride, failOn, sarifPath } =
    parsed;
  const { recordPath, replayPath } = parsed;
  if (recordPath !== undefined && replayPath !== undefined) {
    process.stderr.write(
      'dephawk: --record and --replay do the opposite jobs; pass one\n',
    );
    return 1;
  }
  if (failOn === 'new' && replayPath === undefined) {
    process.stderr.write(
      'dephawk: --fail-on new needs a baseline to compare against (--replay <path>)\n',
    );
    return 1;
  }
  const drafting = subcommand === 'init';
  if (drafting && parsed.sandbox) {
    // Said, not skipped: a run someone believes is confined and is not is
    // worse than one that does not start.
    process.stderr.write(
      'dephawk: --sandbox does not go with init — init learns what a run does, and a confined run would teach it less. Run init first, then run --sandbox with the policy it wrote.\n',
    );
    return 1;
  }
  if (drafting && parsed.harden) {
    process.stderr.write(
      'dephawk: --harden is not applied while init is learning — this run is not restricted\n',
    );
  }

  const outPath = resolve(parsed.outPath ?? 'dephawk.config.js');
  if (drafting && existsSync(outPath) && !parsed.force) {
    process.stderr.write(
      `dephawk: ${outPath} already exists — pass --force to overwrite it\n`,
    );
    return 1;
  }

  // Resolve to an absolute path: it becomes `DEPHAWK_CONFIG` for the whole tree
  // and is matched against the absolute paths the fs interceptor sees, so a
  // relative `--config dephawk.config.js` must not stay relative.
  const configPath =
    configOverride !== null
      ? resolve(process.cwd(), configOverride)
      : discoverConfig(process.cwd(), process.env);
  // A --enforce/--observe flag takes precedence over the ambient DEPHAWK_MODE.
  const loaderEnv: NodeJS.ProcessEnv =
    modeOverride === undefined
      ? process.env
      : { ...process.env, DEPHAWK_MODE: modeOverride };
  // `init` deliberately ignores any existing config and never enforces: it is
  // learning what a run does, and a run that had calls blocked (or allowed by a
  // rule already written) would teach it the wrong thing.
  let policy: Policy;
  try {
    policy = drafting
      ? PERMISSIVE_POLICY
      : await new FileConfigPolicyLoader({ configPath, env: loaderEnv }).load();
  } catch (error) {
    if (!(error instanceof ConfigLoadError)) {
      throw error;
    }
    // Nothing is run. The policy that would stand in for this one is observe
    // mode with nothing denied, and the command would go ahead looking just
    // like a protected run that found nothing (ADR 0026).
    process.stderr.write(
      `dephawk: ${error.message}\n` +
        'dephawk: nothing was run — without its policy this would be an unprotected run. ' +
        'Fix the file, or draft it again with `dephawk init --force <command>`.\n',
    );
    return 1;
  }

  // Resolve the sibling register.js next to this built CLI. As a file URL it is
  // safe to hand to `--import` (spaces are percent-encoded).
  const registerUrl = new URL('./register.js', import.meta.url).href;

  // Every monitored process appends its events to one shared JSONL file (via
  // DEPHAWK_SINK, honoured by register.js) and the parent reports once, instead
  // of each process in the tree printing over the others. The parent holding
  // the events is also what lets it decide an exit code and write SARIF — the
  // command cannot gate anything it never sees.
  const sink = createSink();

  // The one baseline file this run touches — `--record` and `--replay` are
  // mutually exclusive (checked above) — resolved to an absolute path so the
  // interceptor's absolute paths match it.
  const baselineRaw = recordPath ?? replayPath;
  const baselinePath = baselineRaw === undefined ? null : resolve(baselineRaw);

  // Which package manager this is and where it lives, worked out before
  // anything runs — so that nothing the command executes has a say in what
  // counts as the installer, or in which hosts count as its registry. For
  // `guard` always; for `run` when the command is one (`dephawk run npm test`
  // is the first thing anyone types, and npm reading `.npmrc` on the way to
  // the tests is not a finding). Null for any other command.
  //
  // For `init` as well: the draft is for a later `guard` or `run` of the same
  // command, and both let the package manager do its job without a rule (ADR
  // 0020). Drafting those rules anyway wrote a policy about npm's internals —
  // one line for every file npm unpacked, 2,500 of them for one install —
  // around the dozen that were about the project's dependencies. Without
  // `ownScripts`, so what only `run` allows is still drafted and the file
  // serves both.
  const installer =
    subcommand === 'guard' || subcommand === 'run' || drafting
      ? installerProfile({
          command,
          args: commandArgs,
          env: process.env,
          cwd: process.cwd(),
          home: process.env['HOME'] ?? safeHome(),
          ownScripts: subcommand === 'run',
          // A registry on this machine counts here (a local Verdaccio): it
          // is the package manager's registry like any other.
          registries: installRegistries(
            process.cwd(),
            process.env,
            readLockfiles(process.cwd()).packages,
            { loopback: true },
          ),
        })
      : null;
  // The policy the process tree is given says who the installer is, and the
  // installer's own process then lets it do what an install consists of
  // (ADR 0020). `--strict-installer` leaves that out: the package manager is
  // judged by the policy like any other package, as it was before 0.17.1.
  const treePolicy: Policy =
    installer !== null && !parsed.strictInstaller ? { ...policy, installer } : policy;

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...(modeOverride === undefined ? {} : { DEPHAWK_MODE: modeOverride }),
    ...(drafting ? { DEPHAWK_MODE: 'observe' } : {}),
    // NODE_OPTIONS for Node, BUN_OPTIONS + tail calls off for Bun.
    ...runtimeLoaderEnv(process.env, registerUrl),
    DEPHAWK_POLICY: JSON.stringify(treePolicy),
    DEPHAWK_SINK: sink.path,
    // The resolved config path travels to the whole tree so `register.js` can
    // protect it: a dependency that rewrites `dephawk.config.js` grants itself
    // whatever it likes on the next run. Not while drafting — `init` is about to
    // write that file itself.
    ...(configPath !== null && !drafting ? { DEPHAWK_CONFIG: configPath } : {}),
    // The behaviour baseline, protected the same way. `--replay` reads it back
    // after the run to decide `--fail-on new`, so a dependency that overwrites
    // it mid-run — to add the very behaviour it just introduced — would hide
    // its own change from the diff. Reproduced: the gate passed on a poisoned
    // baseline. Covers `--record` too, so the file cannot be pre-seeded.
    ...(baselinePath === null ? {} : { DEPHAWK_BASELINE: baselinePath }),
  };

  // `--harden`: under dephawk's per-package decisions, the runtime's own
  // per-process ones, for what the policy grants to nobody.
  let monitoredArgs = withDenoPreload(command, commandArgs, registerUrl);
  if (parsed.harden && !drafting) {
    const hardened = applyCeiling(
      processCeiling(policy, parsed.hardenKeep),
      command,
      monitoredArgs,
      env,
    );
    if (hardened === null) {
      return 1;
    }
    monitoredArgs = hardened;
  }

  // `--sandbox`: and under both, the kernel — for what no package is granted,
  // whatever route is taken to it.
  let monitoredCommand = command;
  let monitoredEnv = env;
  let egress: EgressRoute | null = null;
  if (parsed.sandbox && !drafting) {
    const install = subcommand === 'guard';
    const request = {
      policy,
      command,
      args: monitoredArgs,
      env,
      cwd: process.cwd(),
      install,
      keep: parsed.sandboxKeep,
      readable: parsed.sandboxRead,
      writable: parsed.sandboxWrite,
      protect: [configPath, baselinePath].filter((path): path is string => path !== null),
      connect: parsed.sandboxConnect,
      pins: parsed.sandboxPins,
      registries: install
        ? installRegistries(process.cwd(), env, readLockfiles(process.cwd()).packages)
        : [],
    };
    // Hosts are granted: the way to them is a proxy outside the sandbox, which
    // has to be listening before the sandbox is made around the command.
    const platform = sandboxPlatform();
    const plan = platform === null ? null : sandboxPlanFor(request, platform);
    if (platform !== null && plan !== null && plan.network === 'hosts') {
      const started = await startEgress({
        rules: plan.egress,
        env,
        platform,
        execPath: process.execPath,
        bridgePath: fileURLToPath(new URL('./egress-bridge.js', import.meta.url)),
      });
      if (!started.ok) {
        process.stderr.write(`dephawk: ${started.reason}\n`);
        return 1;
      }
      egress = started.route;
    }
    const sandboxed = sandboxCommand(
      egress === null ? request : { ...request, env: egress.env, inner: egress.inner },
    );
    if (!sandboxed.ok) {
      await egress?.close();
      process.stderr.write(`dephawk: ${sandboxed.reason}\n`);
      return 1;
    }
    process.stderr.write(
      sandboxNotice(
        egress === null
          ? sandboxed
          : { ...sandboxed, notes: [...sandboxed.notes, ...egress.notes] },
        env['HOME'] ?? safeHome(),
      ),
    );
    monitoredCommand = sandboxed.command;
    monitoredArgs = sandboxed.args;
    monitoredEnv = sandboxed.env;
  }

  // `--advisories`: before anything is installed, is any of it known malware?
  const gate =
    parsed.advisories === 'off' || drafting
      ? null
      : {
          mode: parsed.advisories,
          ...(parsed.advisoriesUrl === undefined
            ? {}
            : { endpoint: parsed.advisoriesUrl }),
          privateScopes: parsed.advisoriesPrivate,
          privateRegistries: privateRegistriesHere(process.cwd(), process.env),
        };
  let lockedBefore: readonly LockedPackage[] = [];
  if (gate !== null) {
    const locked = readLockfiles(process.cwd());
    lockedBefore = locked.packages;
    for (const file of locked.unreadable) {
      process.stderr.write(
        `dephawk: ${file} is binary and cannot be read — \`bun install --save-text-lockfile\` writes one that can\n`,
      );
    }
    if (locked.files.length === 0) {
      process.stderr.write(
        'dephawk: no lockfile here to check first — what this install writes is checked after it\n',
      );
    }
    // A lockfile that is there and was not understood has not been checked,
    // and "0 packages, none listed" would say that it had.
    for (const file of locked.unparsed) {
      process.stderr.write(
        gate.mode === 'strict'
          ? `dephawk: ${file} could not be read as a lockfile, so nothing in it was checked — and --advisories=strict says not to go on without that\n`
          : `dephawk: ${file} could not be read as a lockfile — NOTHING in it was checked against the advisories. --advisories=strict stops instead.\n`,
      );
    }
    const { outcome } = await checkAdvisories(lockedBefore, 'before', gate);
    const unchecked = outcome === 'unchecked' || locked.unparsed.length > 0;
    if (outcome === 'refused' || (unchecked && gate.mode === 'strict')) {
      await egress?.close();
      return ADVISORY_EXIT_CODE;
    }
  }

  const { code: exitCode, started } = await spawnMonitored(
    monitoredCommand,
    monitoredArgs,
    monitoredEnv,
  );
  const events = drainSink(sink);
  // What the package manager did to be a package manager is set apart from
  // what is reported and gated on; the recording, the draft and the HTML
  // report keep every call.
  const split = installer !== null && !parsed.showInstaller ? installer : null;
  const { shown, apart } =
    split === null ? { shown: events, apart: [] } : setApart(events, split);
  const apartNote = split === null ? '' : describeApart(apart, split);
  if (egress !== null) {
    process.stderr.write(egressSummary(egress.attempts()));
    await egress.close();
  }

  // …and after: what the install itself resolved and wrote down.
  // Under `strict`, what the install added and nobody could look up fails the
  // run as well: the promise is that nothing goes unchecked, and by now it is
  // on disk.
  let installedMalware = false;
  if (gate !== null && started) {
    const lockedAfter = readLockfiles(process.cwd());
    const added = addedPackages(lockedBefore, lockedAfter.packages);
    let unchecked = false;
    for (const file of lockedAfter.unparsed) {
      unchecked = true;
      process.stderr.write(
        `dephawk: ${file}, as this install left it, could not be read as a lockfile — what it added was NOT checked against the advisories\n`,
      );
    }
    if (added.length > 0) {
      const { outcome } = await checkAdvisories(added, 'after', gate);
      installedMalware = outcome === 'refused';
      unchecked ||= outcome === 'unchecked';
    }
    if (unchecked && gate.mode === 'strict') {
      installedMalware = true;
    }
  }

  // Nothing ran, so there is nothing to report on. Writing an empty report for
  // a command that never started would only be misleading.
  if (!started) {
    return exitCode;
  }

  if (drafting) {
    writeDraft(
      events,
      outPath,
      installer !== null && !parsed.strictInstaller ? installer : null,
    );
    return exitCode;
  }
  if (installedMalware && exitCode === 0) {
    await reportAggregate(shown, {
      installGuard: subcommand === 'guard',
      sarifPath,
      mode: policy.mode,
      all: events,
      apartNote,
    });
    return ADVISORY_EXIT_CODE;
  }

  await reportAggregate(shown, {
    installGuard: subcommand === 'guard',
    sarifPath,
    mode: policy.mode,
    all: events,
    apartNote,
  });

  if (recordPath !== undefined) {
    writeRecording(events, resolve(recordPath));
  }
  const diff = replayPath === undefined ? undefined : replay(events, resolve(replayPath));
  if (diff === null) {
    return 1;
  }
  const newBehaviours = diff?.added.length ?? 0;

  // A command that failed on its own terms reports that, whatever dephawk saw:
  // its failure is the more immediate thing to fix, and masking it would be a
  // lie about what happened.
  if (exitCode !== 0) {
    return exitCode;
  }
  if (failsThreshold(shown, failOn, newBehaviours)) {
    process.stderr.write(
      `\ndephawk: failing — ${describeFailure(shown, failOn, newBehaviours)} (--fail-on ${failOn})\n`,
    );
    return FINDINGS_EXIT_CODE;
  }
  return 0;
}

/** Canonicalisation shared by recording and replaying, so the two agree. */
function baselineOptions(): { rootPath: string; homeDir: string } {
  return { rootPath: process.cwd(), homeDir: safeHome() };
}

/** Snapshot what the run did, for a later `--replay` to diff against. */
function writeRecording(events: readonly DhEvent[], path: string): void {
  const baseline = recordBaseline(events, baselineOptions());
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, serializeBaseline(baseline), 'utf8');

  process.stderr.write(
    `\ndephawk: recorded ${String(baseline.behaviours.length)} behaviour${
      baseline.behaviours.length === 1 ? '' : 's'
    } to ${path}\n`,
  );
  process.stderr.write(
    '  Commit it. This records what your dependencies DO, not what is safe —\n' +
      '  recording an already-compromised tree makes its behaviour the norm.\n',
  );
}

/**
 * Compare the run against a recorded baseline, or null when it cannot be read.
 *
 * An unreadable baseline is an error rather than an empty comparison: silently
 * diffing against nothing would report "no change" for a run nobody checked.
 */
function replay(events: readonly DhEvent[], path: string): BaselineDiff | null {
  let contents: string;
  try {
    contents = readFileSync(path, 'utf8');
  } catch {
    process.stderr.write(
      `dephawk: cannot read the baseline at ${path} — record one first with --record\n`,
    );
    return null;
  }

  const baseline = parseBaseline(contents);
  if (baseline === null) {
    process.stderr.write(`dephawk: ${path} is not a dephawk baseline\n`);
    return null;
  }

  const diff = diffBaseline(baseline, events, baselineOptions());
  process.stderr.write(
    `\n${formatBaselineDiff(diff, { color: process.env['NO_COLOR'] === undefined })}`,
  );
  return diff;
}

interface Sink {
  readonly directory: string;
  readonly path: string;
}

/**
 * Create the shared event sink inside a fresh private directory.
 *
 * `mkdtemp` matters here. The old name — `dephawk-guard-<pid>-<now>.jsonl`
 * directly in the world-writable temp directory — was guessable: the pid is
 * public and the timestamp spans a few thousand candidates, so anyone with an
 * account on the machine could pre-create every one of them as a symlink and
 * have the guard append attacker-chosen content to a file of their choosing.
 * `mkdtemp` returns an unguessable name and creates the directory 0700, so
 * neither the directory nor the file inside it can be squatted.
 */
function createSink(): Sink {
  // Canonicalise the directory. `tmpdir()` is itself a symlink on macOS
  // (`/var` -> `/private/var`), so an un-resolved sink path never matches the
  // `realpath` of a link that points at it — which is how a dependency truncated
  // the audit log through a symlink alias the tamper check could not recognise.
  // Resolving here means the protected path and every `realpath` speak the same
  // canonical language.
  const directory = realpathSync(mkdtempSync(join(tmpdir(), 'dephawk-guard-')));
  return { directory, path: join(directory, 'events.jsonl') };
}

interface ParsedArgs {
  readonly command: string;
  readonly commandArgs: string[];
  readonly configOverride: string | null;
  readonly modeOverride: string | undefined;
  readonly failOn: FailureThreshold;
  readonly sarifPath: string | undefined;
  readonly outPath: string | undefined;
  readonly force: boolean;
  readonly recordPath: string | undefined;
  readonly replayPath: string | undefined;
  /** `--harden`: also apply the runtime's own permission flags. */
  readonly harden: boolean;
  /** `--harden-keep`: classes the application itself needs. */
  readonly hardenKeep: readonly Sealable[];
  /** `--sandbox`: also confine the process tree with the OS's own sandbox. */
  readonly sandbox: boolean;
  /** `--sandbox-keep`: what the application itself needs left open. */
  readonly sandboxKeep: readonly SandboxKeep[];
  /** `--sandbox-read`: credential stores the application itself reads. */
  readonly sandboxRead: readonly string[];
  /** `--sandbox-write`: more places the application itself writes. */
  readonly sandboxWrite: readonly string[];
  /** `--sandbox-connect`: hosts the application itself reaches. */
  readonly sandboxConnect: readonly string[];
  /** `--sandbox-connect host=address`. */
  readonly sandboxPins: Readonly<Record<string, string>>;
  /** `--advisories`: look the lockfile up in the malware advisories first. */
  readonly advisories: AdvisoryMode;
  /** `--advisories-url`: an OSV-compatible API other than osv.dev. */
  readonly advisoriesUrl: string | undefined;
  /** `--advisories-private`: scopes and names never sent to the feed. */
  readonly advisoriesPrivate: readonly string[];
  /** `--show-installer`: list the package manager's own calls with the rest. */
  readonly showInstaller: boolean;
  /** `--strict-installer`: judge the package manager by the policy alone. */
  readonly strictInstaller: boolean;
}

/** Parse `[flags...] <command> [args...]`, or null (after printing an error). */
function parseArgs(input: readonly string[]): ParsedArgs | null {
  let args = [...input];
  let configOverride: string | null = null;
  let modeOverride: string | undefined;
  let failOn: FailureThreshold = 'none';
  let sarifPath: string | undefined;
  let outPath: string | undefined;
  let force = false;
  let recordPath: string | undefined;
  let replayPath: string | undefined;
  let harden = false;
  const hardenKeep: Sealable[] = [];
  let sandbox = false;
  let showInstaller = false;
  let strictInstaller = false;
  const sandboxKeep: SandboxKeep[] = [];
  const sandboxRead: string[] = [];
  const sandboxWrite: string[] = [];
  const sandboxConnect: string[] = [];
  const sandboxPins: Record<string, string> = {};
  let advisories = advisoryModeFrom(process.env['DEPHAWK_ADVISORIES']);
  let advisoriesUrl = process.env['DEPHAWK_ADVISORIES_URL'] || undefined;
  const advisoriesPrivate: string[] = [];
  while (args[0] !== undefined && args[0].startsWith('--')) {
    const flag = args[0];
    if (flag === '--') {
      args = args.slice(1);
      break;
    }
    if (flag === '--config') {
      configOverride = args[1] ?? null;
      args = args.slice(2);
      continue;
    }
    if (flag === '--enforce' || flag === '--observe') {
      modeOverride = flag.slice(2);
      args = args.slice(1);
      continue;
    }
    if (flag === '--fail-on') {
      const level = args[1];
      if (level === undefined || !isFailureThreshold(level)) {
        process.stderr.write(
          `dephawk: --fail-on expects one of ${FAILURE_THRESHOLDS.join(', ')}\n`,
        );
        return null;
      }
      failOn = level;
      args = args.slice(2);
      continue;
    }
    if (flag === '--sarif') {
      const path = args[1];
      if (path === undefined || path.startsWith('--')) {
        process.stderr.write('dephawk: --sarif expects a path\n');
        return null;
      }
      sarifPath = path;
      args = args.slice(2);
      continue;
    }
    if (flag === '--out') {
      const path = args[1];
      if (path === undefined || path.startsWith('--')) {
        process.stderr.write('dephawk: --out expects a path\n');
        return null;
      }
      outPath = path;
      args = args.slice(2);
      continue;
    }
    if (flag === '--force') {
      force = true;
      args = args.slice(1);
      continue;
    }
    if (flag === '--show-installer') {
      showInstaller = true;
      args = args.slice(1);
      continue;
    }
    if (flag === '--strict-installer') {
      strictInstaller = true;
      args = args.slice(1);
      continue;
    }
    if (flag === '--record' || flag === '--replay') {
      const path = args[1];
      if (path === undefined || path.startsWith('--')) {
        process.stderr.write(`dephawk: ${flag} expects a path\n`);
        return null;
      }
      if (flag === '--record') {
        recordPath = path;
      } else {
        replayPath = path;
      }
      args = args.slice(2);
      continue;
    }
    if (flag === '--harden') {
      harden = true;
      args = args.slice(1);
      continue;
    }
    if (flag === '--harden-keep') {
      const names = (args[1] ?? '').split(',').filter((name) => name.length > 0);
      const unknown = names.find((name) => !isSealable(name));
      if (names.length === 0 || unknown !== undefined) {
        process.stderr.write(
          `dephawk: --harden-keep expects a comma-separated list of ${SEALABLE.join(', ')}\n`,
        );
        return null;
      }
      hardenKeep.push(...names.filter(isSealable));
      harden = true;
      args = args.slice(2);
      continue;
    }
    if (flag === '--sandbox') {
      sandbox = true;
      args = args.slice(1);
      continue;
    }
    if (flag === '--sandbox-keep') {
      const names = (args[1] ?? '').split(',').filter((name) => name.length > 0);
      const unknown = names.find((name) => !isSandboxKeep(name));
      if (names.length === 0 || unknown !== undefined) {
        process.stderr.write(
          `dephawk: --sandbox-keep expects a comma-separated list of ${SANDBOX_KEEPABLE.join(', ')}\n`,
        );
        return null;
      }
      sandboxKeep.push(...names.filter(isSandboxKeep));
      sandbox = true;
      args = args.slice(2);
      continue;
    }
    if (flag === '--sandbox-read' || flag === '--sandbox-write') {
      const paths = (args[1] ?? '').split(',').filter((path) => path.length > 0);
      if (paths.length === 0 || (args[1] ?? '').startsWith('--')) {
        process.stderr.write(`dephawk: ${flag} expects a path, or several with commas\n`);
        return null;
      }
      const absolute = paths.map((path) =>
        path === '~' || path.startsWith('~/')
          ? join(safeHome(), path.slice(1))
          : resolve(path),
      );
      (flag === '--sandbox-read' ? sandboxRead : sandboxWrite).push(...absolute);
      sandbox = true;
      args = args.slice(2);
      continue;
    }
    if (flag === '--sandbox-connect') {
      const list = parseConnectList((args[1] ?? '').split(','));
      const empty = list.hosts.length === 0 && Object.keys(list.pins).length === 0;
      if (empty || list.bad.length > 0 || (args[1] ?? '').startsWith('--')) {
        process.stderr.write(
          `dephawk: --sandbox-connect expects hosts with commas — api.example.com, *.example.com, or host=address${
            list.bad.length > 0 ? ` (not a host: ${list.bad.join(', ')})` : ''
          }\n`,
        );
        return null;
      }
      sandboxConnect.push(...list.hosts);
      Object.assign(sandboxPins, list.pins);
      sandbox = true;
      args = args.slice(2);
      continue;
    }
    if (flag === '--advisories' || flag.startsWith('--advisories=')) {
      const value = flag === '--advisories' ? 'on' : flag.slice('--advisories='.length);
      if (value !== 'on' && value !== 'strict' && value !== 'off') {
        process.stderr.write(
          'dephawk: --advisories takes no value, or =strict, or =off\n',
        );
        return null;
      }
      advisories = value;
      args = args.slice(1);
      continue;
    }
    if (flag === '--advisories-url') {
      const url = args[1];
      if (url === undefined || !/^https?:\/\//.test(url)) {
        process.stderr.write('dephawk: --advisories-url expects an http(s) URL\n');
        return null;
      }
      advisoriesUrl = url;
      if (advisories === 'off') {
        advisories = 'on';
      }
      args = args.slice(2);
      continue;
    }
    if (flag === '--advisories-private') {
      const names = (args[1] ?? '').split(',').filter((name) => name.length > 0);
      if (names.length === 0 || (args[1] ?? '').startsWith('--')) {
        process.stderr.write(
          'dephawk: --advisories-private expects scopes or names, e.g. @acme,internal-tool\n',
        );
        return null;
      }
      advisoriesPrivate.push(...names);
      args = args.slice(2);
      continue;
    }
    process.stderr.write(`dephawk: unknown option ${flag}\n\n${USAGE}`);
    return null;
  }

  const command = args[0];
  if (command === undefined) {
    process.stderr.write(`dephawk: no command given\n\n${USAGE}`);
    return null;
  }
  return {
    command,
    commandArgs: args.slice(1),
    configOverride,
    modeOverride,
    failOn,
    sarifPath,
    outPath,
    force,
    recordPath,
    replayPath,
    harden,
    hardenKeep,
    sandbox,
    sandboxKeep,
    sandboxRead,
    sandboxWrite,
    sandboxConnect,
    sandboxPins,
    advisories,
    advisoriesUrl,
    advisoriesPrivate,
    showInstaller,
    strictInstaller,
  };
}

/** `DEPHAWK_ADVISORIES`: `strict`, or anything truthy for on. */
function advisoryModeFrom(value: string | undefined): AdvisoryMode {
  if (value === undefined || value === '' || value === '0' || value === 'off') {
    return 'off';
  }
  return value === 'strict' ? 'strict' : 'on';
}

/**
 * The module syntax a drafted policy has to be written in for it to load.
 *
 * `.mjs` and `.cjs` say it themselves. Anything else is whatever the nearest
 * `package.json` makes it: an ES module when that says `"type": "module"`, and
 * CommonJS otherwise — including when there is none. The draft used to be
 * `export default` whatever the name, so `--out policy.cjs` wrote a file that
 * could not be loaded, and a plain `dephawk.config.js` depended on the runtime
 * guessing the syntax (Node 20.19 and 22.7 do; earlier 20.x does not).
 */
export function configFormatFor(outPath: string): ConfigFormat {
  if (outPath.endsWith('.mjs')) {
    return 'esm';
  }
  if (outPath.endsWith('.cjs')) {
    return 'cjs';
  }
  return nearestPackageType(dirname(outPath)) === 'module' ? 'esm' : 'cjs';
}

/** The `type` of the closest `package.json` at or above `directory`. */
function nearestPackageType(directory: string): unknown {
  for (let current = directory; ; current = dirname(current)) {
    try {
      const manifest: unknown = JSON.parse(
        readFileSync(join(current, 'package.json'), 'utf8'),
      );
      return typeof manifest === 'object' && manifest !== null
        ? (manifest as Record<string, unknown>)['type']
        : undefined;
    } catch {
      // No manifest here (or not one that parses): the one above decides.
    }
    if (dirname(current) === current) {
      return undefined;
    }
  }
}

/**
 * Draft a policy from what the run did, and say plainly what that means.
 *
 * The warning is not boilerplate. Drafting from behaviour grants whatever was
 * observed, so a package that was already exfiltrating gets an allowlist entry
 * for its collector alongside the entries for your HTTP client — and the file
 * looks equally reasonable either way. Saying so at the moment of writing is
 * the only point where someone is definitely paying attention.
 */
function writeDraft(
  events: readonly DhEvent[],
  outPath: string,
  installer: InstallerProfile | null,
): void {
  const draft = draftPolicy(events, { homeDir: safeHome() });
  writeFileSync(outPath, renderConfig(draft, configFormatFor(outPath)), 'utf8');

  const packages = Object.keys(draft.policy.packages);
  process.stderr.write(`\ndephawk: policy drafted at ${outPath}\n`);
  process.stderr.write(
    packages.length === 0
      ? '  Nothing needed a rule — the run touched nothing sensitive.\n'
      : `  ${String(packages.length)} package${packages.length === 1 ? '' : 's'} granted what they did: ${packages.join(', ')}\n`,
  );

  // Said, so that what is missing from the file is not a surprise: these are
  // calls the draft would otherwise have a rule for.
  const own = installer === null ? [] : setApart(events, installer).apart;
  if (installer !== null && own.length > 0) {
    process.stderr.write(
      `  ${installer.name} itself is not in the draft (${String(own.length)} call${own.length === 1 ? '' : 's'}): \`guard\` and \`run\` let it do its own work, in its own process, with no rule. --strict-installer drafts those too.\n`,
    );
  }

  const review = draft.notes.filter((note) => note.needsReview.length > 0);
  if (review.length > 0) {
    process.stderr.write('  Open-ended grants worth checking first:\n');
    for (const note of review) {
      process.stderr.write(`    ${note.package}: ${note.needsReview.join(', ')}\n`);
    }
  }
  if (draft.unattributed.length > 0) {
    process.stderr.write(
      `  ${String(draft.unattributed.length)} finding${draft.unattributed.length === 1 ? '' : 's'} could not be attributed and were NOT granted — see the file.\n`,
    );
  }

  process.stderr.write(
    '  This grants what the run DID, not what is safe. Read it before you trust it.\n',
  );
}

function safeHome(): string {
  try {
    return homedir();
  } catch {
    return '';
  }
}

/**
 * Apply a process ceiling to the command about to run: permission flags into
 * `NODE_OPTIONS` (which the whole tree inherits, and dephawk puts back into any
 * child started without them), `--deny-*` onto a `deno` command line. Says on
 * stderr what was withheld, so a refusal that follows is not a mystery.
 *
 * Returns the argv to run, or null — after saying why — when the runtime has no
 * permission system to apply it with. Hardening that silently did nothing
 * would be worse than none.
 */
function applyCeiling(
  ceiling: ProcessCeiling,
  command: string,
  args: string[],
  env: NodeJS.ProcessEnv,
): string[] | null {
  const runtime = runtimeName(command);
  const withheld =
    ceiling.sealed.length === 0
      ? 'nothing (your policy grants every class to some package)'
      : ceiling.sealed.map((name) => SEALED_LABEL[name]).join(', ');

  if (runtime === 'bun' || runtime === 'bunx') {
    process.stderr.write(
      'dephawk: --harden has nothing to apply on Bun, which has no permission system. ' +
        'Run without it, or isolate the process from outside (docs/hardening.md).\n',
    );
    return null;
  }
  if (runtime === 'deno') {
    // Deno's own names, and only what it has a flag for: it gates neither
    // workers nor its inspector.
    const denied = [
      ...(ceiling.sealed.includes('spawn') ? ['subprocesses (--deny-run)'] : []),
      ...(ceiling.sealed.includes('native') ? ['native libraries (--deny-ffi)'] : []),
    ];
    process.stderr.write(
      `dephawk: hardened (deno) — withheld from the whole process: ${
        denied.length === 0 ? 'nothing' : denied.join(', ')
      }\n`,
    );
    return withDenoCeiling(args, ceiling);
  }

  const version = probeNodeVersion(command, env);
  const flags = version === null ? null : nodePermissionFlags(ceiling, version);
  if (flags === null) {
    const found = version === null ? 'no node found' : `node ${version.join('.')}`;
    process.stderr.write(
      `dephawk: --harden needs Node ${NODE_PERMISSION_SINCE.join('.')} or later for its permission model (${found}).\n`,
    );
    return null;
  }
  env['NODE_OPTIONS'] = [env['NODE_OPTIONS'] ?? '', ...flags]
    .filter((part) => part.length > 0)
    .join(' ');
  process.stderr.write(
    `dephawk: hardened (node ${version?.join('.') ?? ''}) — withheld from the whole process: ${withheld}\n` +
      '         your own code included; --harden-keep <class> keeps one\n',
  );
  return args;
}

/** The outcome of trying to run the monitored command. */
interface SpawnOutcome {
  readonly code: number;
  /** False when the command could not be started at all. */
  readonly started: boolean;
}

/** Spawn the command with the monitored environment, resolving its exit code. */
function spawnMonitored(
  command: string,
  commandArgs: readonly string[],
  env: NodeJS.ProcessEnv,
): Promise<SpawnOutcome> {
  const child = spawn(command, commandArgs, { stdio: 'inherit', env });
  return new Promise<SpawnOutcome>((resolveOutcome) => {
    child.on('error', (error: Error) => {
      process.stderr.write(`dephawk: failed to start "${command}": ${error.message}\n`);
      resolveOutcome({ code: 127, started: false });
    });
    child.on('exit', (code, signal) => {
      resolveOutcome({ code: signal !== null ? 1 : (code ?? 0), started: true });
    });
  });
}

/** Read every event the monitored tree recorded, then remove the sink. */
function drainSink(sink: Sink): DhEvent[] {
  try {
    return existsSync(sink.path) ? parseSink(readFileSync(sink.path, 'utf8')) : [];
  } catch {
    return [];
  } finally {
    try {
      rmSync(sink.directory, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup of a temp directory — never fail the command over it.
    }
  }
}

interface ReportOptions {
  /** Say so when the run covered an install rather than a plain command. */
  readonly installGuard: boolean;
  readonly sarifPath: string | undefined;
  /** The mode the monitored tree ran in, so the report can advise accordingly. */
  readonly mode: Mode;
  /** Every event, the package manager's own included: the HTML report's. */
  readonly all: readonly DhEvent[];
  /** What was set apart, said in a line — or nothing. */
  readonly apartNote: string;
}

/** Print one aggregated report, and write the artifacts. */
async function reportAggregate(
  events: readonly DhEvent[],
  options: ReportOptions,
): Promise<void> {
  if (options.installGuard) {
    process.stderr.write(
      '\ndephawk: install guard — aggregated across every process spawned:\n',
    );
  }
  new ConsoleReporter({ mode: options.mode }).report(events);
  if (options.apartNote !== '') {
    process.stderr.write(options.apartNote);
  }
  await new HtmlReporter().report(options.all);
  if (options.sarifPath !== undefined) {
    await new SarifReporter({
      outputPath: options.sarifPath,
      toolVersion: toolVersion(),
    }).report(events);
  }
}

/** The command an agent should run for the hook: see {@link hookCommandFor}. */
function hookCommand(agent: AgentKind): string {
  return hookCommandFor({
    execPath: process.execPath,
    cliPath: fileURLToPath(import.meta.url),
    version: toolVersion(),
    agent,
  });
}

/** The value after `--agent`, or undefined. */
function agentFlag(args: readonly string[]): string | undefined {
  const index = args.indexOf('--agent');
  return index === -1 ? undefined : args[index + 1];
}

/**
 * `dephawk hook [--agent <name>]` — the pre-shell-command hook body. Reads the
 * agent's payload on stdin and, for an unmonitored install, refuses it in that
 * agent's own dialect. Never throws: a hook that errors must not break the
 * agent's loop.
 */
async function hookSubcommand(args: readonly string[]): Promise<number> {
  const flag = agentFlag(args);
  const named = flag === undefined ? undefined : parseAgents(flag)?.[0];
  const raw = await readStdin();
  let agent: AgentKind = named ?? 'claude';
  try {
    const payload = JSON.parse(raw) as HookPayload;
    agent = named ?? detectAgent(payload);
    const output = renderHookOutput(decideHook(payload, agent), agent);
    if (output !== null) {
      process.stdout.write(output);
    }
  } catch {
    // Malformed payload or no input — allow. Cursor is installed fail-closed,
    // where silence would block, so it gets an explicit allow.
    const output = renderHookOutput({ block: false }, agent);
    if (output !== null) {
      process.stdout.write(output);
    }
  }
  return 0;
}

const HOOKS_USAGE =
  'usage: dephawk hooks install [--global] [--agent claude,cursor,gemini,codex|all]\n';

/** `dephawk hooks install` — wire the guardrail into one or more AI agents. */
function hooksSubcommand(args: readonly string[]): number {
  if (args[0] !== 'install') {
    process.stderr.write(HOOKS_USAGE);
    return 1;
  }
  const agents = parseAgents(agentFlag(args));
  if (agents === null) {
    process.stderr.write(`dephawk: unknown agent in --agent\n${HOOKS_USAGE}`);
    return 1;
  }
  const root = args.includes('--global') ? homedir() : process.cwd();

  // Validate every target before writing any, so a broken file never leaves the
  // install half-done.
  const plans: { agent: AgentKind; path: string; existing: Record<string, unknown> }[] =
    [];
  for (const agent of agents) {
    const path = join(root, ...AGENTS[agent].file);
    let existing: Record<string, unknown> = {};
    if (existsSync(path)) {
      try {
        existing = JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>;
      } catch {
        process.stderr.write(`dephawk: ${path} is not valid JSON — not touching it\n`);
        return 1;
      }
    }
    plans.push({ agent, path, existing });
  }

  for (const { agent, path, existing } of plans) {
    const updated = withAgentHook(agent, existing, hookCommand(agent));
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, `${JSON.stringify(updated, null, 2)}\n`);
    process.stdout.write(
      `🦅 dephawk: installed the install-guardrail hook in ${path}\n` +
        `   ${AGENTS[agent].note}\n`,
    );
  }
  return 0;
}

/** Read all of stdin as a string (empty if none arrives promptly). */
function readStdin(): Promise<string> {
  return new Promise((resolveStdin) => {
    let data = '';
    let settled = false;
    const finish = (): void => {
      if (!settled) {
        settled = true;
        resolveStdin(data);
      }
    };
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => {
      data += chunk;
    });
    process.stdin.on('end', finish);
    process.stdin.on('close', finish);
    process.stdin.on('error', finish);
    // A PreToolUse hook always gets stdin; guard anyway so it can never hang.
    setTimeout(finish, 2000).unref?.();
  });
}

function toolVersion(): string {
  try {
    const require = createRequire(import.meta.url);
    const pkg = require('../package.json') as { version?: string };
    return pkg.version ?? '0.0.0';
  } catch {
    return '0.0.0';
  }
}

/** `dephawk feed` — see `composition/feed.ts`. */
function feedSubcommand(args: readonly string[]): Promise<number> {
  const tool = toolVersion();
  const registerUrl = new URL('./register.js', import.meta.url).href;
  const bridgePath = fileURLToPath(new URL('./egress-bridge.js', import.meta.url));
  return feedCommand(args, {
    detonate: (spec, options) =>
      detonate(spec, { registerUrl, bridgePath, tool, ...options }),
    registry: createRegistry({ userAgent: `dephawk/${tool}` }),
    now: () => Date.now(),
    out: (text) => process.stdout.write(text),
    err: (text) => process.stderr.write(text),
    append: (path, line) => appendFileSync(resolve(path), line),
    color: shouldColor(process.env, process.stdout.isTTY === true),
  });
}

/**
 * `dephawk x <package>[@version]` — install a package in a throwaway sandbox, run
 * it under dephawk, and report what it actually did. A shareable one-shot audit;
 * `--enforce` blocks anything sensitive, `--json` prints a machine summary.
 */
async function examineSubcommand(args: readonly string[]): Promise<number> {
  const enforce = args.includes('--enforce');
  const asJson = args.includes('--json');
  const spec = args.find((arg) => !arg.startsWith('--'));
  if (spec === undefined) {
    process.stderr.write('usage: dephawk x <package>[@version] [--enforce] [--json]\n');
    return 1;
  }
  const registerUrl = new URL('./register.js', import.meta.url).href;
  const mode: Mode = enforce ? 'enforce' : 'observe';
  process.stderr.write(
    `🦅 dephawk: installing and running ${spec} in a sandbox (${mode} mode — this executes the package)…\n`,
  );

  const result = await examinePackage(spec, { registerUrl, mode });
  if (!result.installed) {
    process.stderr.write(`dephawk: could not install ${spec}\n`);
    return 1;
  }

  const techniques = new Set<string>();
  for (const event of result.events) {
    const technique = detectTechnique(event.capability, event.detail, event.origin);
    if (technique !== null) {
      techniques.add(technique);
    }
  }
  const exfil = detectExfilChains(result.events);

  if (asJson) {
    const findings = result.events
      .filter(
        (event) =>
          event.origin === 'dependency' &&
          // What the report in words lists: a connection or a spawn that no
          // policy grants is a row there, and was missing here — `--json`
          // said nothing of the hosts a package reached.
          (severityOf(event) !== 'normal' ||
            detectTechnique(event.capability, event.detail, event.origin) !== null),
      )
      .map((event) => ({
        package: event.package,
        capability: event.capability,
        detail: event.detail,
        technique: detectTechnique(event.capability, event.detail, event.origin),
        blocked: event.blocked,
      }));
    process.stdout.write(
      `${JSON.stringify(
        {
          package: result.package,
          mode,
          recognisedTechniques: [...techniques].sort(),
          likelyCredentialExfiltration: exfil,
          likelyDnsTunnelExfiltration: detectDnsTunnels(result.events),
          hostIdentityInDnsName: detectHostBeacons(result.events),
          findings,
        },
        null,
        2,
      )}\n`,
    );
    return 0;
  }

  process.stdout.write(`\n🦅 dephawk examined ${result.package}\n`);
  new ConsoleReporter({ mode, write: (text) => process.stdout.write(text) }).report(
    result.events,
  );
  return 0;
}

function discoverConfig(cwd: string, env: NodeJS.ProcessEnv): string | null {
  const fromEnv = env['DEPHAWK_CONFIG'];
  if (fromEnv !== undefined && fromEnv.length > 0) {
    return resolve(cwd, fromEnv);
  }
  for (const name of CONFIG_NAMES) {
    const candidate = resolve(cwd, name);
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  return null;
}

/**
 * Whether this module is the program being run, rather than an import.
 *
 * The comparison has to go through `realpath`. Every package manager installs a
 * `bin` as a **symlink** — `node_modules/.bin/dephawk`, the global bin
 * directory, npx's cache — so `process.argv[1]` is the link while
 * `import.meta.url` is the file it points at (Node resolves the main module's
 * real path unless `--preserve-symlinks-main`). Comparing the two directly was
 * false for every installed copy, which silently turned `npx dephawk …` and
 * `dephawk …` into a no-op: exit 0, no output, nothing monitored. It only ever
 * worked when invoked by path, which is how the test suite and `npm run demo`
 * invoke it — so nothing caught it.
 */
function isProgram(entry: string | undefined, moduleUrl: string): boolean {
  if (entry === undefined) {
    return false;
  }
  if (pathToFileURL(entry).href === moduleUrl) {
    return true;
  }
  try {
    return pathToFileURL(realpathSync(entry)).href === moduleUrl;
  } catch {
    return false; // the entry does not exist on disk (e.g. an eval'd program)
  }
}

if (isProgram(process.argv[1], import.meta.url)) {
  run(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((error: unknown) => {
      const message = error instanceof Error ? error.message : String(error);
      process.stderr.write(`dephawk: ${message}\n`);
      process.exitCode = 1;
    });
}
