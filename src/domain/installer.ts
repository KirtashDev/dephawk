import type { Capability } from './capability.js';
import type { DhEvent } from './event.js';
import { parseFlow } from './flow.js';
import type { Origin } from './origin.js';
import { extractHost, hostMatchesAny } from './host.js';
import { detectTechnique } from './threat.js';

/**
 * The package manager an install was run with, as far as a report needs to
 * know it: where its own code lives, where it downloads from, and where it
 * unpacks.
 */
export interface InstallerProfile {
  /** What to call it: `npm`, `pnpm`, `yarn`. */
  readonly name: string;
  /** The directories its own code is in, as real paths. */
  readonly roots: readonly string[];
  /** The registry hosts this install is configured to download from. */
  readonly registries: readonly string[];
  /** The projects it installs into: it unpacks under their `node_modules`. */
  readonly projects: readonly string[];
  /** Its own cache and store directories, where it keeps what it downloads. */
  readonly stores: readonly string[];
  /**
   * The project's own scripts, as its `package.json` had them before the run.
   * Given by `run` only: under `dephawk run npm test`, the package manager
   * starting `sh -c <your test script>` is the thing you asked for. `guard`
   * leaves it out — during an install every script started is worth a row.
   */
  readonly scripts?: readonly string[];
}

/** As much of a call as deciding whose work it is takes. */
export interface InstallerCall {
  readonly capability: Capability;
  readonly detail: string;
  readonly origin: Origin;
}

export interface Apart {
  /** What a dependency, or your own code, did. */
  readonly shown: DhEvent[];
  /** What the package manager did to do its job. */
  readonly apart: DhEvent[];
}

const windowsToPosix = (path: string): string => path.replaceAll('\\', '/');

const withSlash = (directory: string): string =>
  directory.endsWith('/') ? directory : `${directory}/`;

function inside(path: string, directory: string): boolean {
  return path.startsWith(withSlash(directory));
}

/** A frame with nowhere of its own to point at: the runtime's. */
const RUNTIME_LOCATION = /^(?:node:[^()\s]*|<anonymous>(?::0:0)?|index \d+|native)$/;

/**
 * Whose a stack frame is, for telling the package manager's own calls apart:
 * `own` when the script is in one of its directories, `runtime` for `node:fs`
 * and for built-ins that point nowhere, `foreign` for anything else.
 *
 * A frame is `at name (script:line:column)` or `at script:line:column`, and
 * both the name and the script's path are text the code being watched chooses:
 * a function called `x (/usr/lib/node_modules/npm/a.js:1:1)`, a directory
 * called `y (`. So the script is read from the first parenthesis, it has to
 * *begin* with the installer's directory, and what follows that directory may
 * hold no parenthesis at all. Anything that reads two ways is `foreign`.
 * (The directory itself may: `C:/Program Files (x86)/nodejs/…` is one.)
 *
 * Expects forward slashes; `roots` too.
 */
export function frameOwner(
  frame: string,
  roots: readonly string[],
): 'own' | 'runtime' | 'foreign' {
  const text = frame.trim().replace(/^at /, '');
  const open = text.indexOf('(');
  const location = (
    open !== -1 && text.endsWith(')')
      ? text.slice(open + 1, -1)
      : text.replace(/^async /, '')
  ).replace(/^file:\/\/(?:\/(?=[A-Za-z]:))?/, '');
  for (const root of roots) {
    const prefix = withSlash(root);
    if (location.startsWith(prefix)) {
      return /[()]/.test(location.slice(prefix.length)) ? 'foreign' : 'own';
    }
  }
  return RUNTIME_LOCATION.test(location) ? 'runtime' : 'foreign';
}

/**
 * Whether every frame of a stack is the package manager's own code, in the
 * place it was run from, or the runtime's — and at least one is the first.
 *
 * By place and not by name. A name is something a package gives itself: a
 * tarball can bundle a `node_modules/graceful-fs` of its own, and a project can
 * depend on something called `npm`. Neither is in the directory the package
 * manager was started from.
 */
export function isInstallerStack(
  stack: readonly string[],
  roots: readonly string[],
): boolean {
  let own = false;
  for (const line of stack) {
    const frame = windowsToPosix(line.trim());
    if (!frame.startsWith('at ')) {
      continue; // the separator between a live stack and where it was scheduled
    }
    const owner = frameOwner(frame, roots);
    if (owner === 'foreign') {
      return false;
    }
    own ||= owner === 'own';
  }
  return own;
}

/** `.npmrc`, wherever it is, and the global `npmrc` beside the installation. */
function isInstallerConfig(path: string): boolean {
  return /(?:^|\/)\.?npmrc$/.test(path) || /(?:^|\/)\.yarnrc(?:\.yml)?$/.test(path);
}

/**
 * Where an install puts what it downloads: under a project's `node_modules`,
 * and in the package manager's own cache.
 */
function isUnpacked(path: string, profile: InstallerProfile): boolean {
  return (
    profile.projects.some((project) => inside(path, `${project}/node_modules`)) ||
    profile.stores.some((store) => inside(path, store))
  );
}

/**
 * Whether a call is one an install makes to be an install: reading its
 * settings and its environment, downloading from its registries, unpacking
 * into `node_modules`.
 *
 * This is the half that does not rest on the stack. A script can load the
 * package manager's own libraries and have them act for it, and a recorded
 * stack is only twelve frames deep; so being the installer's code is not
 * enough. The call has to be one of these, and none of these is a way out
 * with anything: a secret read is not a secret sent, the registries are the
 * hosts the install talks to anyway — and the one place its credentials are
 * for — and a file under `node_modules` is what an install is for.
 *
 * Never: a process started (that is how a lifecycle script begins) — except,
 * under `run`, the project's own script word for word — anything
 * outside the project and the cache, any host that is not a registry, and any
 * named technique — but two, both of them what unpacking a tarball is.
 */
export function isInstallWork(call: InstallerCall, profile: InstallerProfile): boolean {
  return isWork(call, profile);
}

/**
 * Whether a spawn is the package manager running one of the project's own
 * scripts: `sh -c <the script, word for word>`, with whatever arguments were
 * passed on after it. Word for word, from a list read before anything ran —
 * a script something wrote into `package.json` during the run is not on it.
 */
function isOwnScript(detail: string, scripts: readonly string[]): boolean {
  return scripts.some((script) => {
    const command = `sh -c ${script}`;
    return detail === command || detail.startsWith(`${command} `);
  });
}

/**
 * The techniques that unpacking a package matches, file for file.
 *
 * `manifest-tamper`: every package has a `package.json`. And
 * `ci-workflow-persistence`: old packages ship their `.travis.yml`, newer ones
 * their `.github/workflows/` — 23 such files in a real tree of 213 packages, 8
 * in this repository's own. Until this was here, `guard --enforce npm install
 * pump` did not install pump: npm unpacking `node_modules/pump/.travis.yml`
 * was refused as the Shai-Hulud plant, and in observe mode the report named
 * the worm once per file.
 *
 * Only for a file under a project's `node_modules` or the installer's own
 * store ({@link isUnpacked}), only for the installer's own code, and — where
 * it grants anything — only in the installer's own process. A lifecycle
 * script that writes a workflow file is named for it wherever it writes it,
 * its own directory included. And the path is the one the file interceptor
 * resolved: a link under `node_modules` that leads to the root of the project
 * is reported as the root.
 */
const UNPACKED_ANYWAY: ReadonlySet<string> = new Set([
  'manifest-tamper',
  'ci-workflow-persistence',
]);

function isWork(call: InstallerCall, profile: InstallerProfile): boolean {
  const detail = windowsToPosix(call.detail);
  const technique = detectTechnique(call.capability, call.detail, call.origin);
  switch (call.capability) {
    case 'os.info':
      return true;
    case 'env.read':
      return technique === null;
    case 'fs.read':
      return (
        technique === null &&
        (isInstallerConfig(detail) ||
          profile.roots.some((root) => inside(detail, root)) ||
          profile.stores.some((store) => inside(detail, store)))
      );
    case 'fs.write':
      return (
        (technique === null || UNPACKED_ANYWAY.has(technique)) &&
        isUnpacked(detail, profile)
      );
    case 'fs.executable':
      // A file unpacked with its execute bit, into a store of its own (pnpm
      // keeps them there). Anywhere else it is refused to the installer as to
      // anyone — `technique` is deliberately not consulted: for a dependency's
      // code, which the installer's libraries are, it is always set.
      return isUnpacked(detail, profile);
    case 'net.connect':
    case 'net.resolve':
      return (
        technique === null && hostMatchesAny(extractHost(detail), profile.registries)
      );
    case 'process.native':
      // A native addon out of its own directory: pnpm links files with one.
      // And the one raw binding a package manager's own code is known to ask
      // for (pnpm 10 does): `util` inspects values and does no I/O. `fs`,
      // `tcp_wrap`, `spawn_sync` and the rest are no part of an install.
      return (
        technique === null &&
        (call.detail === 'process.binding(util)' ||
          profile.roots.some((root) => inside(detail, root)))
      );
    case 'process.spawn':
      return technique === null && isOwnScript(call.detail, profile.scripts ?? []);
    case 'data.egress': {
      // Its credentials, to its registry: what `//host/:_authToken` in
      // `.npmrc` is there for. To any other host it is a row, and a refusal.
      const flow = parseFlow(call.detail);
      return (
        technique === null &&
        flow !== null &&
        hostMatchesAny(extractHost(flow.destination), profile.registries)
      );
    }
    default:
      return false;
  }
}

/**
 * What the package manager may do because it is the package manager: the
 * install work above, and the two things an install cannot finish without —
 * starting a process (a lifecycle script, `git`, a compiler), and sending its
 * own credentials to its own registry.
 *
 * This is the question enforce mode asks, and it is asked only inside the
 * package manager's own process, about a call whose whole stack is the package
 * manager's — see `docs/adr/0020`. {@link isInstallWork} is the narrower
 * question a report asks: a process started is granted here and still listed
 * there, because it is the one thing the installer does that is worth reading.
 *
 * A named technique is never granted: `npm publish`, a detached process, a
 * second runtime, a wiped home directory are refused to the installer as to
 * anyone, and a secret sent anywhere but a registry is too.
 */
export function installerMay(call: InstallerCall, profile: InstallerProfile): boolean {
  if (isInstallWork(call, profile)) {
    return true;
  }
  if (detectTechnique(call.capability, call.detail, call.origin) !== null) {
    return false;
  }
  if (call.capability === 'process.spawn') {
    return true;
  }
  return false;
}

/**
 * Whether an event is the package manager doing its own job.
 *
 * A call that was actually blocked never is: it is why the install stopped.
 * Nor is a call nobody could be named for. The installer's code counts
 * whether it sits under a `node_modules` (and so reads as a dependency) or in
 * a cache of its own (and reads as the application's).
 */
export function isInstallersOwn(event: DhEvent, profile: InstallerProfile): boolean {
  return (
    !event.blocked &&
    event.origin !== 'unknown' &&
    isInstallerStack(event.stack, profile.roots) &&
    isInstallWork(event, profile)
  );
}

/** The same profile with forward slashes, as frames and details are compared. */
export function normaliseProfile(profile: InstallerProfile): InstallerProfile {
  return {
    ...profile,
    roots: profile.roots.map(windowsToPosix),
    projects: profile.projects.map(windowsToPosix),
    stores: profile.stores.map(windowsToPosix),
  };
}

/**
 * Split what an install recorded into what the package manager did to do its
 * job, and everything else.
 *
 * `guard` watches the package manager too, and it should: that is the process
 * the lifecycle scripts are started from. But npm reads every environment
 * variable, reads `.npmrc`, talks to the registry and writes a `package.json`
 * for each package it unpacks — thirty rows of a report, every time, each one
 * marked as sensitive and one of them named after a worm. A report that says
 * the same alarming thing on every run is one nobody reads, and the row that
 * mattered was under it.
 */
export function setApart(events: readonly DhEvent[], given: InstallerProfile): Apart {
  const shown: DhEvent[] = [];
  const apart: DhEvent[] = [];
  if (given.roots.length === 0) {
    return { shown: [...events], apart };
  }
  const profile = normaliseProfile(given);
  for (const event of events) {
    (isInstallersOwn(event, profile) ? apart : shown).push(event);
  }
  return { shown, apart };
}

const plural = (count: number, one: string, many = `${one}s`): string =>
  `${String(count)} ${count === 1 ? one : many}`;

/**
 * One line for what was set apart, so that nothing leaves a report without
 * the report saying so — or an empty string when nothing was.
 */
export function describeApart(
  apart: readonly DhEvent[],
  profile: InstallerProfile,
): string {
  if (apart.length === 0) {
    return '';
  }
  const count = (...capabilities: readonly string[]): number =>
    apart.filter((event) => capabilities.includes(event.capability)).length;
  const parts = [
    [count('env.read', 'os.info'), 'its environment'],
    [count('fs.read'), 'its settings'],
    [count('net.connect', 'net.resolve', 'data.egress'), 'its registry'],
    [count('fs.write', 'fs.executable'), 'the files it unpacked'],
    [count('process.native'), 'its own addons'],
    [count('process.spawn'), 'your own scripts'],
  ]
    .filter(([calls]) => (calls as number) > 0)
    .map(([calls, what]) => `${String(what)} (${String(calls)})`);
  const refused = apart.filter((event) => !event.allowed).length;
  const lines = [
    `dephawk: ${profile.name} itself — ${plural(apart.length, 'call')} set apart from the report: ${parts.join(', ')}.`,
  ];
  if (refused > 0) {
    lines.push(
      `           ${plural(refused, 'is', 'are')} outside your policy: enforce mode would stop ${profile.name} there, so grant it first.`,
    );
  }
  lines.push('           --show-installer lists them; the HTML report has every call.');
  return `${lines.join('\n')}\n`;
}
