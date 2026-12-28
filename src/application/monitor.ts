import type { CapabilityRequest } from '../domain/capability-request.js';
import type { PolicyEngine } from '../domain/policy-engine.js';
import type { Mode } from '../domain/policy.js';
import { createEvent } from '../domain/event.js';
import { namesThisHost, type HostIdentity } from '../domain/host-identity.js';
import type {
  Attributor,
  CapabilityInterceptor,
  Clock,
  Decision,
  Disposable,
  EventSink,
  InterceptedCall,
  InterceptorHealth,
  Reporter,
} from './ports.js';

export interface MonitorDeps {
  readonly policyEngine: PolicyEngine;
  readonly sink: EventSink;
  readonly attributor: Attributor;
  readonly clock: Clock;
  /** Active mode. Only enforce mode turns a disallowed verdict into a block. */
  readonly mode: Mode;
  readonly interceptors: readonly CapabilityInterceptor[];
  readonly reporters: readonly Reporter[];
  /**
   * Who and where this process is, so that a lookup carrying it can be told
   * from any other. Absent or null: no lookup is ever marked.
   */
  readonly hostIdentity?: HostIdentity | null;
}

/**
 * The application orchestrator. Depends only on ports; contains no Node.
 *
 * Lifecycle: {@link start} installs every interceptor and wires it to
 * {@link record}; {@link record} attributes → evaluates → records → decides;
 * {@link stop} tears the interceptors down; {@link report} runs the reporters.
 */
export class Monitor {
  private readonly deps: MonitorDeps;
  private installations: readonly Disposable[] | undefined;
  /** Interceptors whose `install` threw on the last {@link start}, with why. */
  private failures: ReadonlyMap<string, string> = new Map();

  constructor(deps: MonitorDeps) {
    this.deps = deps;
  }

  /**
   * Install all interceptors. Idempotent.
   *
   * Each one is installed on its own: an interceptor that throws — a built-in
   * that does not exist on this runtime, or one that refuses to load in a
   * worker thread — is noted in {@link health} and the rest still go in. The
   * alternative was all-or-nothing, and the nothing happened: one eager
   * `require` that throws inside a worker once took the whole monitor down with
   * it, so every worker ran unwatched. Whether a degraded monitor is acceptable
   * is the caller's decision, not this method's — it reports, it does not judge.
   */
  start(): void {
    if (this.installations !== undefined) {
      return;
    }
    const installations: Disposable[] = [];
    const failures = new Map<string, string>();
    for (const interceptor of this.deps.interceptors) {
      try {
        installations.push(interceptor.install((call) => this.record(call)));
      } catch (error) {
        failures.set(interceptor.name, describeError(error));
      }
    }
    this.installations = installations;
    this.failures = failures;
  }

  /**
   * How installation went, interceptor by interceptor, and where each hook
   * stands now. Before {@link start} every interceptor reads as not installed.
   */
  health(): readonly InterceptorHealth[] {
    const started = this.installations !== undefined;
    return this.deps.interceptors.map((interceptor) => {
      const error = this.failures.get(interceptor.name);
      const installed = started && error === undefined;
      return {
        name: interceptor.name,
        installed,
        ...(error === undefined ? {} : { error }),
        surfaces: installed ? safeSurfaces(interceptor) : [],
      };
    });
  }

  /**
   * The heart of dephawk: attribute the call to a package, evaluate policy,
   * record the event, and return the decision the interceptor must honour.
   */
  record(call: InterceptedCall): Decision {
    const attribution = this.deps.attributor.attribute(call.rawStack);

    const others = involved(attribution);
    const request: CapabilityRequest = {
      capability: call.capability,
      package: attribution.package,
      origin: attribution.origin,
      detail: call.detail,
      stack: attribution.frames,
      ...(call.valueSensitive === true ? { valueSensitive: true } : {}),
      ...(others.length === 0 ? {} : { others }),
      ...(attribution.installer === true ? { installer: true } : {}),
    };

    const verdict = this.deps.policyEngine.evaluate(request);
    // Observe mode lets policy denials through — that is what it is for. A
    // *mandatory* denial is different: it protects dephawk's own audit log,
    // where recording the attempt and allowing it would destroy the record.
    const blocked =
      !verdict.allowed && (this.deps.mode === 'enforce' || verdict.mandatory === true);

    this.deps.sink.emit(
      createEvent({
        capability: request.capability,
        package: request.package,
        origin: request.origin,
        detail: request.detail,
        stack: request.stack,
        sensitive: verdict.sensitive,
        allowed: verdict.allowed,
        blocked,
        reason: verdict.reason,
        initiator: attribution.initiator,
        via: others,
        borrowedBy: verdict.borrowedBy,
        handle: attribution.origin === 'unknown' ? attribution.handle : undefined,
        namesHost: this.namesHost(request),
        timestamp: this.deps.clock.now(),
      }),
    );

    if (blocked) {
      return { allow: false, reason: verdict.reason ?? 'blocked by dephawk policy' };
    }
    return { allow: true };
  }

  private namesHost(request: CapabilityRequest): boolean {
    const identity = this.deps.hostIdentity ?? null;
    return (
      identity !== null &&
      (request.capability === 'net.resolve' || request.capability === 'net.connect') &&
      namesThisHost(request.detail, identity)
    );
  }

  /** Tear down all interceptors. Idempotent. */
  stop(): void {
    if (this.installations === undefined) {
      return;
    }
    for (const installation of this.installations) {
      installation.dispose();
    }
    this.installations = undefined;
  }

  /** Run every reporter over the current event snapshot. */
  async report(): Promise<void> {
    const events = this.deps.sink.snapshot();
    for (const reporter of this.deps.reporters) {
      await reporter.report(events);
    }
  }

  /** The events recorded so far. */
  snapshot(): ReturnType<EventSink['snapshot']> {
    return this.deps.sink.snapshot();
  }
}

/**
 * Everyone involved in a call besides the package it is attributed to: the
 * dependencies beneath it on the stack, then the owner of the handle.
 */
function involved(attribution: {
  readonly package: string | null;
  readonly chain?: readonly string[];
  readonly handle?: string;
}): readonly string[] {
  const { chain, handle } = attribution;
  if (handle === undefined || handle === attribution.package) {
    return chain ?? [];
  }
  if (chain === undefined) {
    return [handle];
  }
  return chain.includes(handle) ? chain : [...chain, handle];
}

function describeError(error: unknown): string {
  if (error instanceof Error) {
    return error.message;
  }
  try {
    return String(error);
  } catch {
    return 'unknown error';
  }
}

/** An interceptor's own report must not be able to break the health check. */
function safeSurfaces(
  interceptor: CapabilityInterceptor,
): ReturnType<NonNullable<CapabilityInterceptor['surfaces']>> {
  try {
    return interceptor.surfaces?.() ?? [];
  } catch {
    return [];
  }
}
