import { describe, it, expect } from 'vitest';
import { Monitor } from '../../src/application/monitor.js';
import type { MonitorDeps } from '../../src/application/monitor.js';
import type { Verdict } from '../../src/domain/verdict.js';
import type { Mode } from '../../src/domain/policy.js';
import type { CapabilityRequest } from '../../src/domain/capability-request.js';
import type { InterceptedCall } from '../../src/application/ports.js';
import {
  FakeAttributor,
  FakeClock,
  FakeInterceptor,
  FakeReporter,
  FakeSink,
  StubPolicyEngine,
} from './doubles.js';

interface Wired {
  monitor: Monitor;
  sink: FakeSink;
  engine: StubPolicyEngine;
  interceptor: FakeInterceptor;
  reporter: FakeReporter;
}

function wire(opts: {
  mode?: Mode;
  verdict?: Verdict | ((r: CapabilityRequest) => Verdict);
  pkg?: string | null;
}): Wired {
  const sink = new FakeSink();
  const engine = new StubPolicyEngine(
    opts.verdict ?? { allowed: true, sensitive: false },
  );
  const interceptor = new FakeInterceptor('fake');
  const reporter = new FakeReporter();
  const deps: MonitorDeps = {
    policyEngine: engine,
    sink,
    attributor: new FakeAttributor({
      package: opts.pkg === undefined ? 'evil-pkg' : opts.pkg,
      origin: opts.pkg === null ? 'application' : 'dependency',
      frames: ['at evil-pkg (node_modules/evil-pkg/index.js:1:1)'],
    }),
    clock: new FakeClock(500),
    mode: opts.mode ?? 'observe',
    interceptors: [interceptor],
    reporters: [reporter],
  };
  return { monitor: new Monitor(deps), sink, engine, interceptor, reporter };
}

const call: InterceptedCall = {
  capability: 'net.connect',
  detail: 'https://evil.example',
  rawStack: 'Error\n  at foo',
};

describe('Monitor.record', () => {
  it('attributes, evaluates, records, and returns the decision', () => {
    const { monitor, sink, engine } = wire({
      verdict: { allowed: false, sensitive: true, reason: 'nope' },
      mode: 'observe',
    });

    const decision = monitor.record(call);

    expect(engine.seen[0]?.package).toBe('evil-pkg');
    expect(engine.seen[0]?.stack).toEqual([
      'at evil-pkg (node_modules/evil-pkg/index.js:1:1)',
    ]);
    expect(sink.events).toHaveLength(1);
    const event = sink.events[0]!;
    expect(event.capability).toBe('net.connect');
    expect(event.detail).toBe('https://evil.example');
    expect(event.allowed).toBe(false);
    expect(event.sensitive).toBe(true);
    expect(event.reason).toBe('nope');
    expect(event.timestamp).toBe(500);
    // observe mode never blocks
    expect(event.blocked).toBe(false);
    expect(decision).toEqual({ allow: true });
  });

  it('blocks a disallowed action in enforce mode', () => {
    const { monitor, sink } = wire({
      verdict: { allowed: false, sensitive: true, reason: 'not allowlisted' },
      mode: 'enforce',
    });

    const decision = monitor.record(call);

    expect(sink.events[0]!.blocked).toBe(true);
    expect(decision).toEqual({ allow: false, reason: 'not allowlisted' });
  });

  it('honours a mandatory denial even in observe mode', () => {
    // Reserved for dephawk's own audit log: merely recording the attempt would
    // be pointless, because the record is what is under attack.
    const { monitor, sink } = wire({
      verdict: {
        allowed: false,
        sensitive: true,
        mandatory: true,
        reason: 'audit log',
      },
      mode: 'observe',
    });

    const decision = monitor.record(call);

    expect(sink.events[0]!.blocked).toBe(true);
    expect(decision).toEqual({ allow: false, reason: 'audit log' });
  });

  it('does not block an allowed action just because it is marked mandatory', () => {
    const { monitor, sink } = wire({
      verdict: { allowed: true, sensitive: false, mandatory: true },
      mode: 'observe',
    });

    expect(monitor.record(call)).toEqual({ allow: true });
    expect(sink.events[0]!.blocked).toBe(false);
  });

  it('supplies a fallback reason when the verdict has none', () => {
    const { monitor } = wire({
      verdict: { allowed: false, sensitive: false },
      mode: 'enforce',
    });
    const decision = monitor.record(call);
    expect(decision.allow).toBe(false);
    if (!decision.allow) {
      expect(decision.reason).toBe('blocked by dephawk policy');
    }
  });

  it('allows an allowed action in enforce mode', () => {
    const { monitor, sink } = wire({
      verdict: { allowed: true, sensitive: false },
      mode: 'enforce',
    });
    const decision = monitor.record(call);
    expect(sink.events[0]!.blocked).toBe(false);
    expect(decision).toEqual({ allow: true });
  });

  it('omits reason on the event when the verdict allows', () => {
    const { monitor, sink } = wire({ verdict: { allowed: true, sensitive: false } });
    monitor.record(call);
    expect('reason' in sink.events[0]!).toBe(false);
  });
});

describe('Monitor lifecycle', () => {
  it('start installs interceptors and wires record end-to-end', () => {
    const { monitor, interceptor, sink } = wire({
      verdict: { allowed: false, sensitive: true, reason: 'x' },
      mode: 'enforce',
    });
    monitor.start();
    expect(interceptor.installed).toBe(1);
    // The interceptor now drives record through its captured callback.
    const decision = interceptor.record!(call);
    expect(decision.allow).toBe(false);
    expect(sink.events).toHaveLength(1);
  });

  it('start is idempotent', () => {
    const { monitor, interceptor } = wire({});
    monitor.start();
    monitor.start();
    expect(interceptor.installed).toBe(1);
  });

  it('stop disposes installations and is idempotent', () => {
    const { monitor, interceptor } = wire({});
    monitor.start();
    monitor.stop();
    monitor.stop();
    expect(interceptor.disposed).toBe(1);
  });

  it('stop before start is a no-op', () => {
    const { monitor, interceptor } = wire({});
    monitor.stop();
    expect(interceptor.disposed).toBe(0);
  });
});

describe('Monitor install isolation', () => {
  function wireMany(interceptors: MonitorDeps['interceptors']): Monitor {
    return new Monitor({
      policyEngine: new StubPolicyEngine({ allowed: true, sensitive: false }),
      sink: new FakeSink(),
      attributor: new FakeAttributor({
        package: null,
        origin: 'application',
        frames: [],
      }),
      clock: new FakeClock(),
      mode: 'observe',
      interceptors,
      reporters: [],
    });
  }

  const failing = (
    name: string,
    error: unknown,
  ): MonitorDeps['interceptors'][number] => ({
    name,
    install: () => {
      throw error;
    },
  });

  it('installs the rest when one interceptor throws', () => {
    const before = new FakeInterceptor('before');
    const after = new FakeInterceptor('after');
    const monitor = wireMany([
      before,
      failing('broken', new Error('no such module')),
      after,
    ]);

    expect(() => monitor.start()).not.toThrow();
    expect(before.installed).toBe(1);
    expect(after.installed).toBe(1);
  });

  it('reports which interceptor failed and why', () => {
    const monitor = wireMany([
      new FakeInterceptor('ok'),
      failing('broken', new Error('no such module')),
    ]);
    monitor.start();

    expect(monitor.health()).toEqual([
      { name: 'ok', installed: true, surfaces: [] },
      { name: 'broken', installed: false, error: 'no such module', surfaces: [] },
    ]);
  });

  it('describes a thrown non-Error without throwing itself', () => {
    const monitor = wireMany([failing('odd', 'plain string')]);
    monitor.start();
    expect(monitor.health()[0]?.error).toBe('plain string');
  });

  it('survives a thrown value that cannot be stringified', () => {
    const hostile = {
      toString(): string {
        throw new Error('nope');
      },
    };
    const monitor = wireMany([failing('odd', hostile)]);
    monitor.start();
    expect(monitor.health()[0]?.error).toBe('unknown error');
  });

  it('reads as not installed before start and after stop', () => {
    const monitor = wireMany([new FakeInterceptor('ok')]);
    expect(monitor.health()[0]?.installed).toBe(false);
    monitor.start();
    expect(monitor.health()[0]?.installed).toBe(true);
    monitor.stop();
    expect(monitor.health()[0]?.installed).toBe(false);
  });

  it('disposes only what was installed', () => {
    const ok = new FakeInterceptor('ok');
    const monitor = wireMany([failing('broken', new Error('x')), ok]);
    monitor.start();
    expect(() => monitor.stop()).not.toThrow();
    expect(ok.disposed).toBe(1);
  });

  it('includes the surfaces an interceptor reports', () => {
    const monitor = wireMany([
      {
        name: 'fs',
        install: () => ({ dispose: () => undefined }),
        surfaces: () => [{ id: 'node:fs.readFileSync', state: 'installed' as const }],
      },
    ]);
    monitor.start();
    expect(monitor.health()[0]?.surfaces).toEqual([
      { id: 'node:fs.readFileSync', state: 'installed' },
    ]);
  });

  it('does not let a broken surfaces() break the health check', () => {
    const monitor = wireMany([
      {
        name: 'fs',
        install: () => ({ dispose: () => undefined }),
        surfaces: () => {
          throw new Error('boom');
        },
      },
    ]);
    monitor.start();
    expect(monitor.health()[0]).toEqual({ name: 'fs', installed: true, surfaces: [] });
  });
});

describe('Monitor.report', () => {
  it('runs every reporter over the snapshot', async () => {
    const { monitor, reporter } = wire({});
    monitor.record(call);
    await monitor.report();
    expect(reporter.calls).toHaveLength(1);
    expect(reporter.calls[0]).toHaveLength(1);
  });

  it('snapshot exposes recorded events', () => {
    const { monitor } = wire({});
    monitor.record(call);
    expect(monitor.snapshot()).toHaveLength(1);
  });
});
