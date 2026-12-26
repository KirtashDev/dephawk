import { envWriteName } from './capability.js';
import type { CapabilityRequest } from './capability-request.js';
import type { Policy, PackagePolicy } from './policy.js';
import type { Verdict } from './verdict.js';
import { isPersistenceTarget, isSensitiveEnv, isSensitivePath } from './sensitivity.js';
import { detectTechnique } from './threat.js';
import { isDephawkConfigPath, protectedPathAffectedBy } from './protected-path.js';
import { isCrossPackageWrite, packageOwningPath } from './package-dir.js';
import { extractHost, hostMatchesAny } from './host.js';
import { installerMay, normaliseProfile, type InstallerProfile } from './installer.js';
import { pathMatchesAny } from './path-glob.js';
import {
  destinationMatchesAny,
  isLocalDestination,
  parseFlow,
  parseSource,
  sourceMatches,
} from './flow.js';

/**
 * The core evaluation contract. Given a request, decide whether policy permits
 * it and whether it is sensitive. Pure: same input → same output, no I/O.
 */
export interface PolicyEngine {
  evaluate(req: CapabilityRequest): Verdict;
}

/**
 * The default {@link PolicyEngine}: mundane actions pass, sensitive ones must be
 * allowlisted per package. Network is allowlist-only regardless of sensitivity
 * (a dependency phoning home is the whole point).
 *
 * Trust follows {@link import('./origin.js').Origin}, not the package name:
 *
 * - `application` — the user's own code, always allowed. dephawk watches
 *   dependencies, not you.
 * - `dependency`  — evaluated against that package's rules, falling back to the
 *   default bucket.
 * - `unknown`     — attribution found no owner at all. Evaluated against the
 *   *default* bucket rather than trusted, so a dependency cannot buy itself a
 *   free pass by laundering a call until its frames fall off the stack.
 *
 * Ahead of all of that sits one rule that answers to nobody: filesystem access
 * to dephawk's own {@link import('./protected-path.js') protected paths} is
 * refused for every origin and in every mode.
 */
export class RulePolicyEngine implements PolicyEngine {
  private readonly policy: Policy;
  private readonly protectedPaths: readonly string[];
  private readonly installer: InstallerProfile | null;

  /**
   * `installerProcess` says that this engine is deciding for the package
   * manager's own process. Without it the policy's installer profile is never
   * consulted: in a lifecycle script's process nothing is the installer,
   * whatever its stack says.
   */
  constructor(
    policy: Policy,
    protectedPaths: readonly string[] = [],
    installerProcess = false,
  ) {
    this.policy = policy;
    this.protectedPaths = protectedPaths;
    this.installer =
      installerProcess && policy.installer !== undefined
        ? normaliseProfile(policy.installer)
        : null;
  }

  evaluate(req: CapabilityRequest): Verdict {
    const sensitive = detectSensitive(req);

    const tampering = this.detectTampering(req);
    if (tampering !== null) {
      return tampering;
    }

    if (req.origin === 'application') {
      return { allowed: true, sensitive };
    }

    // The package manager, in its own process, with nobody else on the stack,
    // doing what an install consists of. Asked before the per-package rules,
    // because npm's own libraries are not packages of this project's and the
    // default bucket was never written with them in mind — it stopped npm at
    // its first read of `.npmrc`. Everyone on that stack is the installer, so
    // there is nobody to have borrowed the grant.
    if (
      this.installer !== null &&
      req.installer === true &&
      installerMay(req, this.installer)
    ) {
      return { allowed: true, sensitive };
    }

    const pkg = this.rulesFor(req.package);
    const verdict = evaluateCapability(req, pkg, sensitive);
    return verdict.allowed ? this.withEveryoneInvolved(req, pkg, verdict) : verdict;
  }

  private rulesFor(name: string | null): PackagePolicy {
    return name === null
      ? this.policy.default
      : (this.policy.packages[name] ?? this.policy.default);
  }

  /**
   * A call the asked package may make — but was it only that package asking?
   *
   * A grant belongs to a package, and a stack names only the package nearest
   * the call. So a dependency with no rights of its own reaches for one that
   * has them: `require('execa')('curl', …)` is attributed to `execa`, and
   * `execa` may spawn. This is the confused deputy, and it is the reason a
   * per-package policy is only as tight as its most generous grant.
   *
   * Everyone else involved is asked the same question. One that would be
   * refused, and that the grant's `via` does not name, has borrowed the
   * permission: noted on the event always, refused under `authority: 'chain'`.
   */
  private withEveryoneInvolved(
    req: CapabilityRequest,
    asked: PackagePolicy,
    verdict: Verdict,
  ): Verdict {
    const others = req.others;
    if (others === undefined || others.length === 0) {
      return verdict;
    }
    const vouched = asked.via ?? [];
    const borrowedBy: string[] = [];
    for (const other of others) {
      if (other === req.package || vouched.includes(other)) {
        continue;
      }
      const theirs = evaluateCapability(
        { ...req, package: other, origin: 'dependency' },
        this.rulesFor(other),
        verdict.sensitive,
      );
      if (!theirs.allowed) {
        borrowedBy.push(other);
      }
    }
    if (borrowedBy.length === 0) {
      return verdict;
    }
    if (this.policy.authority !== 'chain') {
      // Noted, and nothing else: a run that passed before still passes, and is
      // no louder. Whether it should have passed is what `chain` decides.
      return { ...verdict, borrowedBy };
    }
    const through = req.package ?? 'a call nobody could be named for';
    return {
      allowed: false,
      sensitive: true,
      borrowedBy,
      reason: `${borrowedBy.join(', ')} may not do this, and reached it through ${through}`,
    };
  }

  /**
   * A verdict when the request targets one of dephawk's own files, or null.
   *
   * Reads are left alone — knowing the sink exists tells an attacker nothing it
   * cannot learn from `DEPHAWK_SINK` anyway — but any write is refused
   * outright, in observe mode as much as in enforce. This is not policy about
   * the program; it is dephawk keeping its audit log intact.
   */
  private detectTampering(req: CapabilityRequest): Verdict | null {
    if (req.capability !== 'fs.write') {
      return null;
    }
    // dephawk's own config, matched by basename: refused for every origin in
    // both modes. Its absolute path is unknown on a run with no config yet, so a
    // dependency could plant `dephawk.config.js` in the cwd for the next run to
    // load as policy — the basename check refuses that write up front.
    if (isDephawkConfigPath(req.detail)) {
      return {
        allowed: false,
        sensitive: true,
        mandatory: true,
        reason: `${req.detail} is dephawk's own config and cannot be written by a monitored process`,
      };
    }
    if (this.protectedPaths.length === 0) {
      return null;
    }
    const target = protectedPathAffectedBy(req.detail, this.protectedPaths);
    if (target === null) {
      return null;
    }
    return {
      allowed: false,
      sensitive: true,
      mandatory: true,
      reason: `${target} is dephawk's own audit log and cannot be modified`,
    };
  }
}

function detectSensitive(req: CapabilityRequest): boolean {
  // A recognised attack technique (cloud-metadata SSRF, CI-workflow persistence,
  // registry self-publish) is always sensitive, so it surfaces even in observe
  // mode and even for a capability that is otherwise mundane (a plain outbound
  // connection is not sensitive — but a connection to the instance-metadata
  // endpoint is).
  if (detectTechnique(req.capability, req.detail, req.origin) !== null) {
    return true;
  }
  switch (req.capability) {
    case 'fs.write':
      // Writing into another package's directory installs code that will run
      // as that package — high signal wherever the file sits. Writing a shell
      // startup file is persistence for the same reason.
      return (
        isSensitivePath(req.detail) ||
        isPersistenceTarget(req.detail) ||
        isCrossPackageWrite(req.package, packageOwningPath(req.detail))
      );
    case 'fs.executable':
      // Reported only for a path outside the project and every `node_modules`.
      // From a dependency that is a named technique, caught above; from the
      // user's own code it is a build or a test, and is not a finding.
      return false;
    case 'fs.read':
      return isSensitivePath(req.detail);
    case 'env.read':
      // Sensitive by name, or by value (a connection string carrying a password
      // under an innocuous name like `DATABASE_URL`).
      return isSensitiveEnv(req.detail) || req.valueSensitive === true;
    case 'env.write':
      // Only the guarded, security-relevant variables are ever reported as a
      // write (the interceptor filters; ordinary `process.env.FOO = 'bar'` never
      // reaches here), so anything that does is sensitive by construction.
      return true;
    case 'process.spawn':
      // Spawning a process is always high signal — that's the curl-pipe-sh move.
      return true;
    case 'process.native':
      // Loading a native addon bypasses all JS-level interception — high signal.
      return true;
    case 'code.eval':
      // Dynamically executing compiled code is the obfuscated-payload move.
      return true;
    case 'process.memory':
      // Dumping the heap or the diagnostic report exposes every secret in
      // memory and every env var at once — high signal.
      return true;
    case 'net.listen':
      // Opening an inbound listener is a backdoor primitive — high signal.
      return true;
    case 'data.egress':
      // The secret's own bytes were in the outbound data — sensitive whoever
      // sent it and wherever it went.
      return true;
    case 'net.connect':
    case 'net.resolve':
    case 'os.info':
      return false;
  }
}

function allow(sensitive: boolean): Verdict {
  return { allowed: true, sensitive };
}

function deny(sensitive: boolean, reason: string): Verdict {
  return { allowed: false, sensitive, reason };
}

function evaluateCapability(
  req: CapabilityRequest,
  pkg: PackagePolicy,
  sensitive: boolean,
): Verdict {
  switch (req.capability) {
    case 'net.connect': {
      const host = extractHost(req.detail);
      const allowlist = pkg.net?.connect ?? [];
      return hostMatchesAny(host, allowlist)
        ? allow(sensitive)
        : deny(sensitive, `network connection to ${host} is not in the allowlist`);
    }

    case 'net.resolve': {
      // DNS reuses the connect allowlist: resolving a host is a connection
      // precursor (and a DNS-exfil channel), so it is gated by the same rule.
      const host = extractHost(req.detail);
      const allowlist = pkg.net?.connect ?? [];
      return hostMatchesAny(host, allowlist)
        ? allow(sensitive)
        : deny(sensitive, `DNS resolution of ${host} is not in the allowlist`);
    }

    case 'net.listen': {
      return pkg.net?.listen === true
        ? allow(sensitive)
        : deny(sensitive, `opening an inbound listener on ${req.detail} is not allowed`);
    }

    case 'process.spawn': {
      return pkg.spawn === true
        ? allow(sensitive)
        : deny(sensitive, 'spawning child processes is not allowed');
    }

    case 'process.native': {
      return pkg.native === true
        ? allow(sensitive)
        : deny(sensitive, `loading native addon ${req.detail} is not allowed`);
    }

    case 'code.eval': {
      return pkg.eval === true
        ? allow(sensitive)
        : deny(sensitive, 'dynamic code execution (vm) is not allowed');
    }

    case 'process.memory': {
      return pkg.memory === true
        ? allow(sensitive)
        : deny(sensitive, `dumping process memory (${req.detail}) is not allowed`);
    }

    case 'env.read': {
      if (!sensitive) {
        return allow(sensitive);
      }
      const env = pkg.env ?? false;
      const permitted = env === true || (Array.isArray(env) && env.includes(req.detail));
      return permitted
        ? allow(sensitive)
        : deny(sensitive, `reading secret env var ${req.detail} is not allowed`);
    }

    case 'env.write': {
      // Reuses the same `env` grant as reads. A package trusted with the
      // environment is trusted with it in both directions, and a separate key
      // would buy nothing: the guarded set is small, non-secret, and named in
      // the drafted config as `env: ['NODE_OPTIONS']` either way.
      const name = envWriteName(req.detail);
      const env = pkg.env ?? false;
      const permitted = env === true || (Array.isArray(env) && env.includes(name));
      return permitted
        ? allow(sensitive)
        : deny(sensitive, `setting the environment variable ${name} is not allowed`);
    }

    case 'fs.read': {
      if (!sensitive) {
        return allow(sensitive);
      }
      return pathMatchesAny(req.detail, pkg.fs?.read ?? [])
        ? allow(sensitive)
        : deny(sensitive, `reading sensitive path ${req.detail} is not allowed`);
    }

    case 'fs.write': {
      // One package writing into another's directory is refused on its own
      // terms, not via the path allowlist: the file being written is ordinary,
      // and what makes it an attack is *who* is writing it. Granting a write
      // allowlist for your own paths must never buy the right to overwrite a
      // sibling dependency.
      const owner = packageOwningPath(req.detail);
      if (isCrossPackageWrite(req.package, owner)) {
        return deny(
          true,
          `writing into another package's directory (${String(owner)}) would ` +
            `make code run as that package`,
        );
      }
      if (!sensitive) {
        return allow(sensitive);
      }
      return pathMatchesAny(req.detail, pkg.fs?.write ?? [])
        ? allow(sensitive)
        : deny(sensitive, `writing sensitive path ${req.detail} is not allowed`);
    }

    case 'fs.executable': {
      return pathMatchesAny(req.detail, pkg.fs?.executable ?? [])
        ? allow(sensitive)
        : deny(
            sensitive,
            `making ${req.detail} executable, outside the project, is not allowed`,
          );
    }

    case 'os.info': {
      // Informational; recorded but never blocked.
      return allow(sensitive);
    }

    case 'data.egress': {
      return evaluateFlow(req.detail, pkg);
    }
  }
}

/**
 * Whether a secret may go where it was seen going.
 *
 * An explicit `flows` entry is the whole answer for the sources it covers.
 * Without one the answer is derived: the package must be allowed to reach the
 * destination *and* to hold the secret. Either alone is not enough — a package
 * allowed to talk to its telemetry host is not thereby allowed to send your
 * registry token there, which is the case no host allowlist can express and
 * the reason this capability exists.
 */
function evaluateFlow(detail: string, pkg: PackagePolicy): Verdict {
  const flow = parseFlow(detail);
  if (flow === null) {
    return deny(true, 'a secret left the process (destination unknown)');
  }
  const { source, destination } = flow;

  for (const [pattern, destinations] of Object.entries(pkg.flows ?? {})) {
    if (sourceMatches(source, pattern)) {
      return destinationMatchesAny(destination, destinations)
        ? allow(true)
        : deny(true, `${source} may not be sent to ${destination}`);
    }
  }

  if (isLocalDestination(destination)) {
    return allow(true);
  }
  const host = extractHost(destination);
  if (!hostMatchesAny(host, pkg.net?.connect ?? [])) {
    return deny(true, `${source} was sent to ${host}, which is not in the allowlist`);
  }
  if (!mayHold(pkg, source)) {
    return deny(
      true,
      `${source} was sent to ${host} by a package that is not allowed to read it`,
    );
  }
  return allow(true);
}

/** Whether the package's read grants cover a flow's source. */
function mayHold(pkg: PackagePolicy, source: string): boolean {
  const parsed = parseSource(source);
  if (parsed === null) {
    return false;
  }
  if (parsed.kind === 'env') {
    const env = pkg.env ?? false;
    return env === true || (Array.isArray(env) && env.includes(parsed.name));
  }
  return pathMatchesAny(parsed.name, pkg.fs?.read ?? []);
}
