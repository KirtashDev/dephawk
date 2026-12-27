import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { DhEvent } from '../domain/event.js';
import type { Mode } from '../domain/policy.js';
import { PERMISSIVE_POLICY } from '../domain/policy.js';
import { isInstallerStack } from '../domain/installer.js';
import { auditCommand } from './monitored-run.js';
import { installerProfile } from './installer.js';

export interface ExamineOptions {
  readonly registerUrl: string;
  /** `observe` (default) records; `enforce` blocks anything sensitive. */
  readonly mode?: Mode;
}

export interface ExamineResult {
  /** The package name (version/tag stripped from the spec). */
  readonly package: string;
  /** Whether `npm install` actually ran. */
  readonly installed: boolean;
  /** Every event from installing *and* importing the package. */
  readonly events: DhEvent[];
}

/**
 * Install a package into a throwaway sandbox and run it under dephawk, so a
 * report can say what it *actually does* — the install-time lifecycle scripts
 * (`preinstall`/`postinstall`, where many attacks fire) and its import-time
 * behaviour (where a runtime stealer runs). The empty-allowlist policy means
 * `observe` records everything and `enforce` blocks everything sensitive
 * (deny-by-default). The sandbox is a temp directory, removed on the way out.
 *
 * This deliberately *executes* the package: that is the only way to see what it
 * does. Run it on packages you are investigating, and prefer `enforce` for ones
 * you do not trust.
 */
export async function examinePackage(
  spec: string,
  options: ExamineOptions,
): Promise<ExamineResult> {
  const directory = realpathSync(mkdtempSync(join(tmpdir(), 'dephawk-x-')));
  try {
    writeFileSync(
      join(directory, 'package.json'),
      JSON.stringify({ name: 'dephawk-examine', private: true, version: '0.0.0' }),
    );

    const shared = {
      policy: PERMISSIVE_POLICY,
      registerUrl: options.registerUrl,
      cwd: directory,
      ...(options.mode === undefined ? {} : { mode: options.mode }),
    };

    // A local path/tarball spec is relative to the caller's cwd, but npm runs in
    // the sandbox — resolve it to an absolute path first.
    const installSpec = isLocalSpec(spec) ? resolve(spec) : spec;

    // Install (covers pre/postinstall lifecycle scripts) — with `--save`, so the
    // real installed name lands in package.json even for a tag/range/file/git
    // spec, which is what we then import.
    const install = await auditCommand(
      'npm',
      [
        'install',
        '--no-audit',
        '--no-fund',
        '--silent',
        // Copy a local (`file:`) package into node_modules instead of symlinking
        // it, so its code runs from `node_modules/<pkg>` and is attributed to the
        // dependency — a symlinked path resolves outside node_modules and would
        // be miscredited to "your code".
        '--install-links',
        installSpec,
      ],
      shared,
    );
    const name = installedName(directory) ?? packageNameOf(spec);

    // … then import it, which runs the module's top-level code (`import()`
    // handles both ESM and CommonJS; the errors are swallowed — a package that
    // needs config to load still revealed its load-time behaviour).
    const imported = install.started
      ? await auditCommand(
          'node',
          [
            '--input-type=module',
            '-e',
            `import(${JSON.stringify(name)}).then(() => {}, () => {})`,
          ],
          shared,
        )
      : { started: false, exitCode: 0, events: [] as DhEvent[] };

    // Keep only what a *dependency* did that reaches *outside* the throwaway
    // sandbox. Two kinds of noise are dropped:
    //   - npm's own install toolchain (`@npmcli/*`, `pacote`, `graceful-fs`, …)
    //     reaching the registry and reading its config while it installs;
    //   - filesystem access confined to the sandbox itself — npm extracting the
    //     tarball, Node loading the module. Those are not the package reaching
    //     for anything of yours.
    // What survives is the high-signal behaviour: reading your secrets, egress,
    // spawning processes, native/eval — the moves an audit actually cares about.
    const events = [
      ...install.events.filter((event) => !isInstallersOwnCode(event, installerRoots())),
      ...imported.events,
    ].filter((event) => {
      if (event.origin !== 'dependency' || isNpmToolchain(event.package)) {
        return false;
      }
      if (
        (event.capability === 'fs.read' || event.capability === 'fs.write') &&
        isInsideDirectory(directory, event.detail)
      ) {
        return false;
      }
      return true;
    });

    return { package: name, installed: install.started, events };
  } finally {
    try {
      rmSync(directory, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup.
    }
  }
}

/** Where the `npm` that `x` is about to run lives; empty when it cannot be told. */
function installerRoots(): readonly string[] {
  const home = process.env['HOME'] ?? process.env['USERPROFILE'] ?? '';
  const profile = installerProfile({
    command: 'npm',
    env: process.env,
    cwd: process.cwd(),
    home,
    registries: [],
  });
  return profile === null ? [] : profile.roots.map((root) => root.replaceAll('\\', '/'));
}

/**
 * True when a call recorded during the install was made by npm's own code and
 * nobody else's: every frame is in the directory npm was run from, or is the
 * runtime's.
 *
 * The list of names below was the only test, and a list of names goes stale
 * the day npm ships a new library. npm 11 ships `undici`, which compiles its
 * HTTP parser from WebAssembly, and `dephawk x fsevents` — a package with no
 * dependencies at all — reported `undici → eval WebAssembly.compile` as
 * something fsevents did. So did six other popular packages. A report about
 * one package that lists what the installer did is how a report stops being
 * read.
 *
 * By place, as `guard` tells npm's work apart (ADR 0019): a tarball can bundle
 * its own `node_modules/undici`, and that one is not in npm's directory. One
 * frame from anywhere else — the package's script, a library it brought — and
 * the row stays. A call that was blocked always stays.
 */
export function isInstallersOwnCode(event: DhEvent, roots: readonly string[]): boolean {
  return roots.length > 0 && !event.blocked && isInstallerStack(event.stack, roots);
}

/**
 * True when `path` is `directory` itself or something inside it.
 *
 * Exported so the boundary can be tested against the real implementation rather
 * than a copy of it. The separator is appended before the prefix test, and that
 * is load-bearing: a bare `startsWith` is how Node's own permission model
 * over-granted in CVE-2026-58043, matching a granted `/home/app/data` against a
 * never-allowlisted `/home/app/data-secrets`. Here the same mistake fails the
 * other way — a sibling temp directory swallowed by this filter would silently
 * *drop* a real finding out of the audit — which is exactly the kind of bug a
 * green test suite never shows you.
 */
export function isInsideDirectory(directory: string, path: string): boolean {
  return path === directory || path.startsWith(`${directory}/`);
}

/**
 * npm's own install machinery, which runs (monitored) during `npm install` and
 * would otherwise pollute the report with npm reaching the registry and reading
 * its own config. The whole `@npmcli` scope plus the fetch/install utilities that
 * touch the network, filesystem or environment. Benign npm deps (string utils,
 * etc.) never surface anyway — they touch nothing sensitive.
 */
const NPM_TOOLCHAIN: ReadonlySet<string> = new Set([
  'npm',
  'npx',
  'pacote',
  'cacache',
  'node-gyp',
  'make-fetch-happen',
  'minipass-fetch',
  'npm-registry-fetch',
  'npm-package-arg',
  'read-package-json',
  'read-package-json-fast',
  'ssri',
  'sigstore',
  'bin-links',
  'proc-log',
]);

/** A local path or tarball spec (relative to the caller), not a registry name. */
export function isLocalSpec(spec: string): boolean {
  return (
    spec.startsWith('.') ||
    spec.startsWith('/') ||
    spec.startsWith('~') ||
    spec.endsWith('.tgz') ||
    spec.endsWith('.tar.gz')
  );
}

/** The name npm just added to the sandbox's dependencies (the real installed name). */
function installedName(directory: string): string | undefined {
  try {
    const manifest = JSON.parse(
      readFileSync(join(directory, 'package.json'), 'utf8'),
    ) as {
      dependencies?: Record<string, unknown>;
    };
    const names = Object.keys(manifest.dependencies ?? {});
    return names[0];
  } catch {
    return undefined;
  }
}

export function isNpmToolchain(pkg: string | null): boolean {
  if (pkg === null) {
    return false;
  }
  return (
    pkg.startsWith('@npmcli/') || pkg.startsWith('@sigstore/') || NPM_TOOLCHAIN.has(pkg)
  );
}

/**
 * The bare package name from an install spec: `lodash@4` → `lodash`,
 * `@scope/pkg@1.2.3` → `@scope/pkg`. A leading `@` is the scope, so the version
 * separator is the *next* `@`.
 */
export function packageNameOf(spec: string): string {
  const scoped = spec.startsWith('@');
  const at = spec.indexOf('@', scoped ? 1 : 0);
  return at === -1 ? spec : spec.slice(0, at);
}
