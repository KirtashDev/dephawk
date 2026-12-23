/**
 * The application's ports (hexagonal boundary).
 *
 * Everything the {@link import('./monitor.js').Monitor} depends on is an
 * interface declared here. Concrete Node-touching implementations live in
 * `src/adapters/**` and are wired only in the composition root. This file also
 * re-exports the core domain contracts so consumers have a single import site
 * for "all the ports", per the target architecture.
 */

import type { Capability } from '../domain/capability.js';

// Re-exported core contracts (defined in the domain to keep dependencies
// pointing inward — the domain never imports the application).
export type { CapabilityRequest } from '../domain/capability-request.js';
export type { Verdict } from '../domain/verdict.js';
export type { PolicyEngine } from '../domain/policy-engine.js';
export type { DhEvent } from '../domain/event.js';
export type { Policy, PackagePolicy, Mode } from '../domain/policy.js';
export type { Origin } from '../domain/origin.js';

import type { DhEvent } from '../domain/event.js';
import type { Origin } from '../domain/origin.js';
import type { Policy } from '../domain/policy.js';

/**
 * A raw, *unattributed* capability call as seen by an interceptor. The
 * interceptor knows what happened and the raw stack, but not which package is
 * responsible — attribution is the {@link Monitor}'s job.
 */
export interface InterceptedCall {
  readonly capability: Capability;
  /** Path, host, command, or env var name. */
  readonly detail: string;
  /** The full, unparsed stack trace string captured at the call site. */
  readonly rawStack: string;
  /**
   * Set by the interceptor when the *value* behind {@link detail} is a secret
   * even though its name is not (an env var holding a connection string with an
   * embedded password). Only the flag crosses this boundary — never the value.
   */
  readonly valueSensitive?: boolean;
}

/** The result handed back to an interceptor: allow the call, or deny it. */
export type Decision =
  { readonly allow: true } | { readonly allow: false; readonly reason: string };

/** Something that can be torn down. Local definition — we don't rely on `using`. */
export interface Disposable {
  dispose(): void;
}

/** The outcome of attributing a raw stack to a package. */
export interface Attribution {
  /** The responsible package, or null when {@link origin} is not `dependency`. */
  readonly package: string | null;
  /**
   * Whether the call came from a dependency, the user's own code, or nowhere
   * identifiable. Policy trusts `application` only — see
   * {@link import('../domain/origin.js').Origin}.
   */
  readonly origin: Origin;
  /** The relevant stack frames, with dephawk's own frames removed. */
  readonly frames: readonly string[];
  /**
   * For a call nobody could be named for: the package whose module load began
   * the chain of work it came out of. A lead for the reader, not an
   * attribution — policy never sees it.
   */
  readonly initiator?: string;
  /**
   * The other dependencies on the stack, nearest first. They did not make the
   * call; they are how it came to be made.
   */
  readonly chain?: readonly string[];
  /**
   * The package whose `require` produced the function being called, when that
   * is known and is not {@link package}. Unlike a frame, it does not fall off
   * the stack when the call is deferred or handed to someone else to make.
   */
  readonly handle?: string;
  /**
   * True when every frame of the live stack — all of it, not the frames kept
   * for display — is the package manager's own code or the runtime's, and so
   * is the stack the call was scheduled from. False when a frame is somebody
   * else's. Absent when the stack is the runtime's alone, and always absent
   * from an attributor that was not told where the package manager lives.
   */
  readonly installer?: boolean;
}

/**
 * Finds which package originated a call from its raw stack. Injectable, so the
 * Monitor is testable without touching real stack traces.
 */
export interface Attributor {
  attribute(rawStack: string): Attribution;
}

/** A sink for decided events. */
export interface EventSink {
  emit(event: DhEvent): void;
  snapshot(): readonly DhEvent[];
}

/** An injectable clock. No scattered `Date.now()`. */
export interface Clock {
  now(): number;
}

/**
 * Where one member an interceptor hooks stands on this runtime — see
 * {@link CapabilityInterceptor.surfaces}.
 */
export interface SurfaceState {
  /** A readable name for the member: `node:fs.readFileSync`, `globalThis.fetch`. */
  readonly id: string;
  /**
   * `installed` — dephawk's hook is the function in place. `displaced` —
   * something has since been written over it (usually another instrumenting
   * library wrapping on top, which still reaches dephawk's hook underneath).
   * `absent` — the runtime has no such member, so nothing was hooked.
   */
  readonly state: 'installed' | 'displaced' | 'absent';
}

/**
 * An interceptor for one capability. `install` starts intercepting and returns
 * a handle to stop. The callback records the call and returns the decision the
 * interceptor must honour (throw/deny in enforce mode).
 *
 * The handle `install` returns is the *only* way to take the hooks back out,
 * and it goes to the {@link import('./monitor.js').Monitor} alone. Nothing a
 * monitored program can reach — a process listener, a global, an export — may
 * lead to it: a dependency that can uninstall the monitor has no need to evade
 * it.
 */
export interface CapabilityInterceptor {
  readonly name: string;
  install(record: (call: InterceptedCall) => Decision): Disposable;
  /**
   * What this interceptor hooks and whether each hook is still in place.
   * Optional: an interceptor that does not say is reported as installed with no
   * detail. Cheap enough to call at startup and again at exit, never on the
   * path of an intercepted call.
   */
  surfaces?(): readonly SurfaceState[];
}

/** How one interceptor's installation went — see {@link import('./monitor.js').Monitor.health}. */
export interface InterceptorHealth {
  readonly name: string;
  /** False when `install` threw; {@link error} then says why. */
  readonly installed: boolean;
  readonly error?: string;
  readonly surfaces: readonly SurfaceState[];
}

/** Presents the collected events (console, HTML, …). */
export interface Reporter {
  report(events: readonly DhEvent[]): void | Promise<void>;
}

/** Loads the effective policy from env, config file, and defaults. */
export interface PolicyLoader {
  load(): Promise<Policy>;
}
