import type { Capability } from './capability.js';
import type { Origin } from './origin.js';
import { redactSecrets, stripControlChars } from './redact.js';

/**
 * An immutable value object: one decided capability request.
 *
 * `allowed` is the mode-independent policy verdict; `blocked` records whether
 * the call was *actually* prevented (only true in enforce mode when a
 * disallowed action occurs). Keeping both lets the report say, in observe mode,
 * "this WOULD be blocked in enforce" without re-deriving policy.
 */
export interface DhEvent {
  readonly capability: Capability;
  /** Attributed package, or null when {@link origin} is not `dependency`. */
  readonly package: string | null;
  /** Who made the call: a dependency, the user's own code, or nobody known. */
  readonly origin: Origin;
  /** Path, host, command, or env var name — the subject of the action. */
  readonly detail: string;
  /** Attributed stack frames (dephawk frames stripped). */
  readonly stack: readonly string[];
  readonly sensitive: boolean;
  readonly allowed: boolean;
  readonly blocked: boolean;
  readonly reason?: string;
  /**
   * For an unattributed call: the package whose module load began the work it
   * came out of. A lead, never an attribution.
   */
  readonly initiator?: string;
  /**
   * The other dependencies involved in the call: the rest of those on the
   * stack, and the package whose import produced the function.
   */
  readonly via?: readonly string[];
  /**
   * Those of {@link via} that would themselves have been refused, and reached
   * this through {@link package}. Under `authority: 'chain'` that refused it.
   */
  readonly borrowedBy?: readonly string[];
  /**
   * For an unattributed call: the package whose import produced the function
   * that was called. A lead, like {@link initiator}.
   */
  readonly handle?: string;
  /**
   * True when the name looked up or connected to carries this machine's
   * hostname and user name — see
   * {@link import('./host-identity.js').namesThisHost}. Decided where the call
   * is made, because the report may be rendered somewhere else.
   */
  readonly namesHost?: boolean;
  /** Epoch milliseconds from the injected clock. */
  readonly timestamp: number;
}

export interface CreateEventInput {
  readonly capability: Capability;
  readonly package: string | null;
  readonly origin: Origin;
  readonly detail: string;
  readonly stack: readonly string[];
  readonly sensitive: boolean;
  readonly allowed: boolean;
  readonly blocked: boolean;
  readonly reason?: string | undefined;
  readonly initiator?: string | undefined;
  readonly via?: readonly string[] | undefined;
  readonly borrowedBy?: readonly string[] | undefined;
  readonly handle?: string | undefined;
  readonly namesHost?: boolean | undefined;
  readonly timestamp: number;
}

/**
 * Build a frozen {@link DhEvent}. `reason` is omitted when absent.
 *
 * This is the single funnel every recorded event passes through, which makes it
 * the one place to {@link redactSecrets redact} — after policy has evaluated the
 * real request, and before any reporter, sink or SARIF file sees it. A spawn's
 * detail is the whole command line, so without this a token passed as an
 * argument would be written into the report dephawk asks you to publish.
 */
export function createEvent(input: CreateEventInput): DhEvent {
  const base = {
    capability: input.capability,
    package: input.package,
    origin: input.origin,
    detail: clean(input.detail),
    stack: Object.freeze([...input.stack]),
    sensitive: input.sensitive,
    allowed: input.allowed,
    blocked: input.blocked,
    timestamp: input.timestamp,
  };
  const event: DhEvent = {
    ...base,
    ...(input.reason === undefined ? {} : { reason: clean(input.reason) }),
    ...(input.initiator === undefined ? {} : { initiator: input.initiator }),
    ...(input.via === undefined || input.via.length === 0
      ? {}
      : { via: Object.freeze([...input.via]) }),
    ...(input.borrowedBy === undefined
      ? {}
      : { borrowedBy: Object.freeze([...input.borrowedBy]) }),
    ...(input.handle === undefined ? {} : { handle: input.handle }),
    ...(input.namesHost === true ? { namesHost: true } : {}),
  };
  return Object.freeze(event);
}

/**
 * Strip control characters, then redact secrets — the order matters, so a
 * control character cannot split a token to slip past redaction, and no escape
 * sequence or newline reaches a reporter, the drafted config, or the sink.
 */
function clean(text: string): string {
  if (knownClean.has(text)) {
    return text;
  }
  const cleaned = redactSecrets(stripControlChars(text));
  // Remember only strings that came through untouched. One that needed
  // redacting is never kept — a cache of them would be a list of the secrets
  // dephawk has seen, held for the life of the process.
  if (cleaned === text && text.length <= CLEAN_MEMO_MAX_LENGTH) {
    if (knownClean.size >= CLEAN_MEMO_SIZE) {
      knownClean.clear();
    }
    knownClean.add(text);
  }
  return cleaned;
}

/**
 * Strings already found to need no cleaning. Redaction runs a dozen regular
 * expressions over every detail, and a dependency reading the same file or
 * variable in a loop pays for all of them each time — measured at ~15% of a
 * recorded call. Bounded, and cleared wholesale when full.
 */
const knownClean = new Set<string>();
const CLEAN_MEMO_SIZE = 512;
const CLEAN_MEMO_MAX_LENGTH = 512;
