import type { Capability } from './capability.js';
import type { Origin } from './origin.js';

/**
 * An attempt by some code to exercise a sensitive capability.
 *
 * This is the pivot value object between adapters and the core: an interceptor
 * produces one, the {@link import('./policy-engine.js').PolicyEngine} evaluates
 * it, and the application turns it into a {@link import('./event.js').DhEvent}.
 * It is pure data and never references Node types.
 */
export interface CapabilityRequest {
  readonly capability: Capability;
  /** Attributed package, or null when {@link origin} is not `dependency`. */
  readonly package: string | null;
  /** Who made the call: a dependency, the user's own code, or nobody known. */
  readonly origin: Origin;
  /** Path, host, command, or env var name — the subject of the action. */
  readonly detail: string;
  /** Attributed stack frames (dephawk frames already stripped). */
  readonly stack: readonly string[];
  /**
   * True when the value behind {@link detail} is a secret even though its name
   * is not — a connection-string env var, say. Makes the read sensitive without
   * the value ever leaving the interceptor.
   */
  readonly valueSensitive?: boolean;
  /**
   * The other dependencies involved in the call, besides {@link package}: the
   * rest of those on the stack, and the package whose import produced the
   * function being called. See
   * {@link import('./policy.js').Authority}.
   */
  readonly others?: readonly string[];
  /**
   * True when this is the package manager's own process and every frame of
   * the call is the package manager's own code — see
   * {@link import('./installer.js').installerMay}.
   */
  readonly installer?: boolean;
}
