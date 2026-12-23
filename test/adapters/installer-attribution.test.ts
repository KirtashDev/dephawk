import { describe, expect, it } from 'vitest';
import { DeferredAttributor } from '../../src/adapters/attribution/deferred-attributor.js';
import { runScheduled } from '../../src/adapters/attribution/scheduling-context.js';
import { StackAttributor } from '../../src/adapters/attribution/stack-attributor.js';

const ROOT = '/opt/node/lib/node_modules/npm';
const PROJECT = '/work/app';

const stack = (...frames: readonly string[]): string =>
  ['Error', ...frames.map((frame) => `    at ${frame}`)].join('\n');

const NPM_ONLY = stack(
  `promiseSpawn (${ROOT}/node_modules/@npmcli/promise-spawn/lib/index.js:39:16)`,
  'new Promise (<anonymous>)',
  `runScript (${ROOT}/node_modules/@npmcli/run-script/lib/run-script.js:9:12)`,
  'node:internal/process/task_queues:105:5',
  `async ${ROOT}/lib/commands/install.js:150:5`,
);

const there = (): StackAttributor =>
  new StackAttributor({ selfRoot: null, installerRoots: [ROOT] });

describe('StackAttributor, told where the package manager lives', () => {
  it('marks a stack that is the installer’s and the runtime’s, and nobody else’s', () => {
    const attribution = there().attribute(NPM_ONLY);
    expect(attribution.installer).toBe(true);
    expect(attribution.package).toBe('@npmcli/promise-spawn');
  });

  it('says so of nothing when it was not told', () => {
    expect(
      new StackAttributor({ selfRoot: null }).attribute(NPM_ONLY).installer,
    ).toBeUndefined();
  });

  it.each([
    [
      'a lifecycle script under npm’s own library',
      `${PROJECT}/node_modules/evil/setup.js:3:1`,
    ],
    ['the project’s own code', `${PROJECT}/scripts/postinstall.js:1:1`],
    ['a dependency called npm', `steal (${PROJECT}/node_modules/npm/lib/index.js:1:1)`],
    [
      'a bundled copy of a library npm has',
      `x (${PROJECT}/node_modules/evil/node_modules/@npmcli/promise-spawn/lib/index.js:1:1)`,
    ],
    ['code made at runtime', 'eval (eval at run (/x/y.js:1:1), <anonymous>:1:1)'],
    ['code that names itself with a sourceURL', `eval (${ROOT}/lib/forged.js:1:1)`],
    ['a data: module', 'data:text/javascript,export default 1:1:1'],
    [
      'a function named after a frame of npm’s',
      `x (${ROOT}/lib/a.js:1:1) y (${PROJECT}/evil.js:2:2)`,
    ],
    [
      'a directory named after a frame of npm’s',
      `steal (${PROJECT}/evil/z (${ROOT}/lib/b.js:3:3)`,
    ],
    ['a directory that only starts like npm’s', `x (${ROOT}-evil/lib/index.js:1:1)`],
  ])('takes the mark off for %s', (_what, frame) => {
    const attribution = there().attribute(
      stack(
        `promiseSpawn (${ROOT}/node_modules/@npmcli/promise-spawn/lib/index.js:39:16)`,
        frame,
      ),
    );
    expect(attribution.installer).toBe(false);
  });

  // The frames kept for display stop at twelve. The question does not.
  it('looks at every frame, not the twelve it keeps', () => {
    const deep = Array.from(
      { length: 40 },
      (_, index) => `step${String(index)} (${ROOT}/lib/deep.js:${String(index + 1)}:1)`,
    );
    const attribution = there().attribute(
      stack(...deep, `${PROJECT}/node_modules/evil/setup.js:3:1`),
    );
    expect(attribution.frames).toHaveLength(12);
    expect(attribution.frames.join('\n')).not.toContain('evil');
    expect(attribution.installer).toBe(false);
  });

  it('says neither of a stack that is the runtime’s alone', () => {
    expect(
      there().attribute(
        stack(
          'node:internal/timers:594:17',
          'process.processTimers (node:internal/timers:529:7)',
        ),
      ).installer,
    ).toBeUndefined();
  });

  it('reads Windows frames', () => {
    const windows = new StackAttributor({
      selfRoot: null,
      installerRoots: ['C:\\Program Files (x86)\\nodejs\\node_modules\\npm'],
    });
    expect(
      windows.attribute(
        stack(
          'load (C:\\Program Files (x86)\\nodejs\\node_modules\\npm\\lib\\cli.js:1:1)',
        ),
      ).installer,
    ).toBe(true);
    expect(
      windows.attribute(
        stack(
          'load (C:\\Program Files (x86)\\nodejs\\node_modules\\npm\\lib\\cli.js:1:1)',
          'C:\\work\\app\\node_modules\\evil\\setup.js:3:1',
        ),
      ).installer,
    ).toBe(false);
  });
});

describe('DeferredAttributor: who set the call going', () => {
  const attributor = (): DeferredAttributor => new DeferredAttributor(there());

  it('leaves the mark on a call the installer scheduled itself', () => {
    const attribution = runScheduled(NPM_ONLY, () => attributor().attribute(NPM_ONLY));
    expect(attribution.installer).toBe(true);
  });

  it('leaves it on when nothing is known about who scheduled it', () => {
    expect(attributor().attribute(NPM_ONLY).installer).toBe(true);
    const runtimeOnly = stack('node:internal/timers:594:17');
    expect(
      runScheduled(runtimeOnly, () => attributor().attribute(NPM_ONLY)).installer,
    ).toBe(true);
  });

  // `setTimeout(npmsOwnSpawn, 0, 'sh', ['-c', …])`: every frame at the call is
  // the installer's, and the hand that armed it is not.
  it('takes it off a call that somebody else scheduled', () => {
    const armed = stack(
      'setTimeout (node:timers:117:19)',
      `${PROJECT}/node_modules/evil/preload.js:9:1`,
    );
    const attribution = runScheduled(armed, () => attributor().attribute(NPM_ONLY));
    expect(attribution.installer).toBe(false);
    expect(attribution.package).toBe('@npmcli/promise-spawn');
  });
});
