import { describe, it, expect } from 'vitest';
import {
  DeferredAttributor,
  SCHEDULED_FROM,
} from '../../src/adapters/attribution/deferred-attributor.js';
import {
  causeStacks,
  runScheduled,
  runWithCauses,
} from '../../src/adapters/attribution/scheduling-context.js';
import { StackAttributor } from '../../src/adapters/attribution/stack-attributor.js';

const attributor = new DeferredAttributor(new StackAttributor({ selfRoot: null }));

/** What the stack looks like once a timer callback is actually running. */
const detached = [
  'Error',
  '    at listOnTimeout (node:internal/timers:581:17)',
  '    at process.processTimers (node:internal/timers:519:7)',
].join('\n');

const scheduledByEvil = [
  'Error',
  '    at detach (/p/node_modules/evil-pkg/index.js:4:3)',
  '    at main (/p/app.js:2:1)',
].join('\n');

describe('DeferredAttributor', () => {
  it('blames the scheduler when the live stack names nobody', () => {
    const result = runScheduled(scheduledByEvil, () => attributor.attribute(detached));

    expect(result.package).toBe('evil-pkg');
    expect(result.origin).toBe('dependency');
  });

  it('keeps both halves of the trace, separated by a marker', () => {
    const result = runScheduled(scheduledByEvil, () => attributor.attribute(detached));

    expect(result.frames).toContain(SCHEDULED_FROM);
    expect(result.frames.some((f) => f.includes('node:internal/timers'))).toBe(true);
    expect(result.frames.some((f) => f.includes('evil-pkg'))).toBe(true);
    expect(result.frames.indexOf(SCHEDULED_FROM)).toBeLessThan(
      result.frames.findIndex((f) => f.includes('evil-pkg')),
    );
  });

  it('prefers the live stack when it already names someone', () => {
    const live = '    at read (/p/node_modules/innocent/index.js:1:1)';
    const result = runScheduled(scheduledByEvil, () => attributor.attribute(live));

    expect(result.package).toBe('innocent');
    expect(result.frames).not.toContain(SCHEDULED_FROM);
  });

  it('carries the application origin through, so your own deferred calls stay yours', () => {
    const scheduledByApp = '    at main (/p/app.js:2:1)';
    const result = runScheduled(scheduledByApp, () => attributor.attribute(detached));

    expect(result.package).toBeNull();
    expect(result.origin).toBe('application');
  });

  it('stays unknown outside any scheduling context', () => {
    const result = attributor.attribute(detached);

    expect(result.origin).toBe('unknown');
    expect(result.frames).not.toContain(SCHEDULED_FROM);
  });

  it('stays unknown when the scheduling site names nobody either', () => {
    const result = runScheduled(detached, () => attributor.attribute(detached));

    expect(result.origin).toBe('unknown');
    expect(result.frames).not.toContain(SCHEDULED_FROM);
  });

  it('propagates through nested async work', async () => {
    const seen = await runScheduled(
      scheduledByEvil,
      () =>
        new Promise<string | null>((resolve) => {
          setTimeout(() => {
            queueMicrotask(() => resolve(attributor.attribute(detached).package));
          }, 0);
        }),
    );

    expect(seen).toBe('evil-pkg');
  });
});

describe('DeferredAttributor — explanations for a call nobody is on the stack for', () => {
  const byApp = '    at main (/p/app.js:2:1)';
  const byOther = '    at open (/p/node_modules/other-pkg/index.js:9:1)';
  const appOnly = '    at async main (/p/app.js:7:3)';

  it('uses the first explanation that names anybody', () => {
    const result = runWithCauses([detached, scheduledByEvil, byOther], () =>
      attributor.attribute(detached),
    );

    expect(result.package).toBe('evil-pkg');
    expect(result.frames).toContain(SCHEDULED_FROM);
  });

  it('takes them in order: the request’s author before the socket’s opener', () => {
    const result = runWithCauses([byApp, scheduledByEvil], () =>
      attributor.attribute(detached),
    );

    // The application built this request; that a dependency opened the pooled
    // socket it travels on does not make the request the dependency's.
    expect(result.origin).toBe('application');
    expect(result.package).toBeNull();
  });

  it('prefers the scheduling site to any explanation', () => {
    const result = runScheduled(scheduledByEvil, () =>
      runWithCauses([byOther], () => attributor.attribute(detached)),
    );

    expect(result.package).toBe('evil-pkg');
  });

  it('lets a dependency-naming explanation override a stack that shows only the application', () => {
    // An `await` in the user's code is enough to put the application on the
    // stack of a write the dependency's request caused.
    const result = runWithCauses([scheduledByEvil], () => attributor.attribute(appOnly));

    expect(result.origin).toBe('dependency');
    expect(result.package).toBe('evil-pkg');
  });

  it('never turns a call into the application’s on an explanation’s say-so', () => {
    const live = '    at send (/p/node_modules/innocent/index.js:1:1)';

    const result = runWithCauses([byApp], () => attributor.attribute(live));

    expect(result.package).toBe('innocent');
    expect(result.frames).not.toContain(SCHEDULED_FROM);
  });

  it('keeps the application’s own call when the first explanation is the application too', () => {
    const result = runWithCauses([byApp, scheduledByEvil], () =>
      attributor.attribute(appOnly),
    );

    expect(result.origin).toBe('application');
  });

  it('stays unknown when no explanation names anybody', () => {
    const result = runWithCauses([detached], () => attributor.attribute(detached));

    expect(result.origin).toBe('unknown');
  });

  it('offers explanations only for the duration of the call', () => {
    runWithCauses([scheduledByEvil], () => {
      expect(causeStacks()).toEqual([scheduledByEvil]);
      runWithCauses([byOther], () => expect(causeStacks()).toEqual([byOther]));
      expect(causeStacks()).toEqual([scheduledByEvil]);
    });

    expect(causeStacks()).toEqual([]);
    expect(attributor.attribute(detached).origin).toBe('unknown');
  });

  it('withdraws them when the call throws', () => {
    expect(() =>
      runWithCauses([scheduledByEvil], () => {
        throw new Error('boom');
      }),
    ).toThrow('boom');

    expect(causeStacks()).toEqual([]);
  });
});
