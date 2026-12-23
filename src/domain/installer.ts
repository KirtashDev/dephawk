import type { DhEvent } from './event.js';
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
}

export interface Apart {
  /** What a dependency, or your own code, did. */
  readonly shown: DhEvent[];
  /** What the package manager did to do its job. */
  readonly apart: DhEvent[];
}

const windowsToPosix = (path: string): string => path.replaceAll('\\', '/');

/**
 * `node:fs`, or a built-in with nowhere to point at: `Promise (<anonymous>)`,
 * which V8 also writes as line 0, column 0. Code that was `eval`ed has a line.
 */
const isRuntimeFrame = (frame: string): boolean =>
  /^at (?:async )?node:/.test(frame) ||
  /^at [^()]* \(node:[^()]*\)$/.test(frame) ||
  /^at [^()]* \(<anonymous>(?::0:0)?\)$/.test(frame) ||
  /^at (?:async )?Promise\.[A-Za-z]+ \(index \d+\)$/.test(frame);

/**
 * The script a frame says it is in, or null when the frame could be read two
 * ways.
 *
 * A frame is `at name (script:line:column)` or `at script:line:column`, and
 * both the name and the script's path are text a dependency chooses: a
 * function called `x (/usr/lib/node_modules/npm/a.js:1:1)`, a directory called
 * `y (`. So a frame with more than one ` (` is not read at all — it is nobody's,
 * and the call it belongs to is shown.
 */
function scriptOf(frame: string): string | null {
  const text = frame.trim().replace(/^at /, '');
  const open = text.indexOf(' (');
  if (open === -1) {
    return text.replace(/^async /, '').replace(/^file:\/\//, '');
  }
  if (text.includes(' (', open + 1) || !text.endsWith(')')) {
    return null;
  }
  return text.slice(open + 2, -1).replace(/^file:\/\//, '');
}

function inside(path: string, directory: string): boolean {
  return path.startsWith(directory.endsWith('/') ? directory : `${directory}/`);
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
function isInstallerStack(stack: readonly string[], roots: readonly string[]): boolean {
  let own = false;
  for (const frame of stack) {
    if (isRuntimeFrame(frame.trim())) {
      continue;
    }
    const script = scriptOf(windowsToPosix(frame));
    if (script === null || !roots.some((root) => inside(script, root))) {
      return false;
    }
    own = true;
  }
  return own;
}

/** `.npmrc`, wherever it is, and the global `npmrc` beside the installation. */
function isInstallerConfig(path: string): boolean {
  return /(?:^|\/)\.?npmrc$/.test(path) || /(?:^|\/)\.yarnrc(?:\.yml)?$/.test(path);
}

/** A file under a project's `node_modules`: where an install unpacks. */
function isUnpacked(path: string, projects: readonly string[]): boolean {
  return projects.some((project) => inside(path, `${project}/node_modules`));
}

/**
 * Whether a call is one an install makes to be an install: reading its
 * settings and its environment, downloading from its registries, unpacking
 * into `node_modules`.
 *
 * This is the half that does not rest on the stack. A script can load the
 * package manager's own libraries and have them act for it, and a stack is
 * only twelve frames deep; so being the installer's code is not enough to be
 * set apart. The call has to be one of these, and none of these is a way out
 * with anything: a secret read is not a secret sent, the registries are the
 * hosts the install talks to anyway, and a file under `node_modules` is what
 * an install is for.
 *
 * Never set apart: a process started (that is how a lifecycle script begins),
 * anything actually blocked, anything outside the project, any host that is
 * not a registry, and any named technique — but one. Unpacking a package
 * writes its `package.json`, which is the `manifest-tamper` pattern exactly,
 * and every install does it.
 */
function isInstallWork(event: DhEvent, profile: InstallerProfile): boolean {
  if (event.blocked) {
    return false;
  }
  const detail = windowsToPosix(event.detail);
  const technique = detectTechnique(event.capability, event.detail, event.origin);
  switch (event.capability) {
    case 'os.info':
      return true;
    case 'env.read':
      return technique === null;
    case 'fs.read':
      return (
        technique === null &&
        (isInstallerConfig(detail) || profile.roots.some((root) => inside(detail, root)))
      );
    case 'fs.write':
      return (
        (technique === null || technique === 'manifest-tamper') &&
        isUnpacked(detail, profile.projects)
      );
    case 'net.connect':
    case 'net.resolve':
      return (
        technique === null && hostMatchesAny(extractHost(detail), profile.registries)
      );
    default:
      return false;
  }
}

/** Whether an event is the package manager doing its own job. */
export function isInstallersOwn(event: DhEvent, profile: InstallerProfile): boolean {
  return (
    event.origin === 'dependency' &&
    isInstallerStack(event.stack, profile.roots) &&
    isInstallWork(event, profile)
  );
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
  const profile = {
    ...given,
    roots: given.roots.map(windowsToPosix),
    projects: given.projects.map(windowsToPosix),
  };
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
    [count('net.connect', 'net.resolve'), 'its registry'],
    [count('fs.write'), 'the files it unpacked'],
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
