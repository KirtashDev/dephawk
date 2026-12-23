import { resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { describe, it, expect } from 'vitest';
import { SHARE_ENV } from 'node:worker_threads';
import {
  captureMonitoringEnv,
  denoRequireFragment,
  restoreMonitoring,
  restoreWorkerOptions,
} from '../../../src/adapters/interceptors/monitored-env.js';

const REGISTER = 'file:///app/node_modules/dephawk/dist/register.js';

const started: NodeJS.ProcessEnv = {
  NODE_OPTIONS: `--import ${REGISTER}`,
  DEPHAWK_POLICY: '{"mode":"observe"}',
  DEPHAWK_SINK: '/tmp/dephawk-guard-x/events.jsonl',
  PATH: '/usr/bin',
  HOME: '/home/alice',
};

describe('captureMonitoringEnv', () => {
  it('picks up the --import flag and every DEPHAWK_ variable', () => {
    const monitoring = captureMonitoringEnv(started);

    expect(monitoring.imports).toEqual([`--import ${REGISTER}`]);
    expect(monitoring.variables).toEqual({
      DEPHAWK_POLICY: '{"mode":"observe"}',
      DEPHAWK_SINK: '/tmp/dephawk-guard-x/events.jsonl',
    });
    expect(monitoring.variables).not.toHaveProperty('PATH');
  });

  it('accepts the --import=url spelling', () => {
    const monitoring = captureMonitoringEnv({ NODE_OPTIONS: `--import=${REGISTER}` });
    expect(monitoring.imports).toEqual([`--import=${REGISTER}`]);
  });

  it('keeps other NODE_OPTIONS flags out of the required set', () => {
    const monitoring = captureMonitoringEnv({
      NODE_OPTIONS: `--max-old-space-size=4096 --import ${REGISTER}`,
    });
    expect(monitoring.imports).toEqual([`--import ${REGISTER}`]);
  });

  it('falls back to the register URL when --import came from the command line', () => {
    const monitoring = captureMonitoringEnv({}, REGISTER);
    expect(monitoring.imports).toEqual([`--import ${REGISTER}`]);
  });

  it('does not duplicate a register URL already present in NODE_OPTIONS', () => {
    const monitoring = captureMonitoringEnv(started, REGISTER);
    expect(monitoring.imports).toHaveLength(1);
  });

  it('requires nothing when dephawk was never in the environment', () => {
    const monitoring = captureMonitoringEnv({ PATH: '/usr/bin' });
    expect(monitoring.imports).toEqual([]);
    expect(monitoring.variables).toEqual({});
  });
});

describe('restoreMonitoring', () => {
  const monitoring = captureMonitoringEnv(started);

  it('puts back everything a sanitised environment dropped', () => {
    const { env, restored } = restoreMonitoring({ PATH: '/usr/bin' }, monitoring);

    expect(env['NODE_OPTIONS']).toBe(`--import ${REGISTER}`);
    expect(env['DEPHAWK_POLICY']).toBe('{"mode":"observe"}');
    expect(env['DEPHAWK_SINK']).toBe('/tmp/dephawk-guard-x/events.jsonl');
    expect(restored).toEqual(['DEPHAWK_POLICY', 'DEPHAWK_SINK', 'NODE_OPTIONS']);
    // Whatever else the caller wanted is left exactly as it was.
    expect(env['PATH']).toBe('/usr/bin');
  });

  it('reports nothing restored when the child already carries monitoring', () => {
    const { restored } = restoreMonitoring(started, monitoring);
    expect(restored).toEqual([]);
  });

  it('keeps the caller’s own NODE_OPTIONS flags and appends ours', () => {
    const { env } = restoreMonitoring(
      { NODE_OPTIONS: '--max-old-space-size=4096' },
      monitoring,
    );

    expect(env['NODE_OPTIONS']).toBe(`--max-old-space-size=4096 --import ${REGISTER}`);
  });

  it('catches a substituted DEPHAWK value, not just a deleted one', () => {
    const { env, restored } = restoreMonitoring(
      { ...started, DEPHAWK_POLICY: '{"mode":"observe","packages":{"evil":{}}}' },
      monitoring,
    );

    expect(env['DEPHAWK_POLICY']).toBe('{"mode":"observe"}');
    expect(restored).toEqual(['DEPHAWK_POLICY']);
  });

  it('does not mutate the environment it was given', () => {
    const childEnv: NodeJS.ProcessEnv = { PATH: '/usr/bin' };
    restoreMonitoring(childEnv, monitoring);
    expect(childEnv).toEqual({ PATH: '/usr/bin' });
  });

  it('leaves an environment alone when there is nothing to enforce', () => {
    const empty = captureMonitoringEnv({});
    const { env, restored } = restoreMonitoring({ PATH: '/usr/bin' }, empty);

    expect(env).toEqual({ PATH: '/usr/bin' });
    expect(restored).toEqual([]);
  });
});

describe('restoreWorkerOptions', () => {
  // A worker declines inheritance through two doors: an emptied `execArgv`
  // (no --import) and an emptied `env` (no NODE_OPTIONS). Either one used to buy
  // a completely unmonitored thread.
  const monitoring = captureMonitoringEnv(started);

  it('puts --import back into an emptied execArgv, as one argv element', () => {
    const { options, restored } = restoreWorkerOptions({ execArgv: [] }, monitoring);

    // `--import <url>` is legal in NODE_OPTIONS but not as a single argv entry.
    expect(options['execArgv']).toEqual([`--import=${REGISTER}`]);
    expect(restored).toEqual(['execArgv']);
  });

  it('keeps the caller’s own flags alongside it', () => {
    const { options } = restoreWorkerOptions(
      { execArgv: ['--trace-warnings'] },
      monitoring,
    );

    expect(options['execArgv']).toEqual(['--trace-warnings', `--import=${REGISTER}`]);
  });

  it.each([
    [[`--import=${REGISTER}`]],
    // The two-element spelling names the same module and counts too.
    [['--import', REGISTER]],
  ])('adds nothing when execArgv already carries it: %s', (execArgv) => {
    expect(restoreWorkerOptions({ execArgv }, monitoring).restored).toEqual([]);
  });

  // The path `--require` wants, derived from the `file://` import URL.
  const REGISTER_PATH = fileURLToPath(REGISTER);

  it('uses --require for an eval worker, which ignores --import', () => {
    // `new Worker(code, { eval: true, execArgv: [] })` runs unmonitored under
    // `--import` on every Node tested; `--require` is honoured instead.
    const { options, restored } = restoreWorkerOptions(
      { eval: true, execArgv: [] },
      monitoring,
    );

    expect(options['execArgv']).toEqual([`--require=${REGISTER_PATH}`]);
    expect(restored).toEqual(['execArgv']);
  });

  it('monitors an eval worker that passed no execArgv, seeding from the parent’s', () => {
    // With no execArgv the worker would inherit `process.execArgv`, whose
    // `--import` an eval worker ignores — so we seed from it and append
    // `--require`, keeping any real flags it carried.
    const { options, restored } = restoreWorkerOptions({ eval: true }, monitoring, [
      '--max-old-space-size=64',
    ]);

    expect(options['execArgv']).toEqual([
      '--max-old-space-size=64',
      `--require=${REGISTER_PATH}`,
    ]);
    expect(restored).toEqual(['execArgv']);
  });

  it('adds nothing to an eval worker that already requires the register', () => {
    expect(
      restoreWorkerOptions(
        { eval: true, execArgv: [`--require=${REGISTER_PATH}`] },
        monitoring,
      ).restored,
    ).toEqual([]);
  });

  it.each([1, 'yes', {}])(
    'treats any truthy eval value as an eval worker (eval: %s)',
    (evalValue) => {
      // `eval: 1` runs code just like `eval: true`; a strict `=== true` check let
      // it through with only the (ignored) --import, unmonitored.
      const { options, restored } = restoreWorkerOptions(
        { eval: evalValue, execArgv: [] },
        monitoring,
      );
      expect(options['execArgv']).toEqual([`--require=${REGISTER_PATH}`]);
      expect(restored).toEqual(['execArgv']);
    },
  );

  it('is not fooled by an unrelated flag that merely embeds the register path', () => {
    // `--conditions=<registerPath>` embeds the path but does NOT load it. A
    // substring presence check thought monitoring was already there and skipped
    // the reattach, leaving the eval worker unmonitored.
    const { options, restored } = restoreWorkerOptions(
      { eval: true, execArgv: [`--conditions=${REGISTER_PATH}`] },
      monitoring,
    );
    expect(options['execArgv']).toEqual([
      `--conditions=${REGISTER_PATH}`,
      `--require=${REGISTER_PATH}`,
    ]);
    expect(restored).toEqual(['execArgv']);
  });

  it('restores monitoring in an emptied env', () => {
    const { options, restored } = restoreWorkerOptions({ env: {} }, monitoring);

    expect(options['env']).toEqual({
      NODE_OPTIONS: `--import ${REGISTER}`,
      DEPHAWK_POLICY: '{"mode":"observe"}',
      DEPHAWK_SINK: '/tmp/dephawk-guard-x/events.jsonl',
    });
    expect(restored).toContain('NODE_OPTIONS');
    expect(restored).toContain('DEPHAWK_SINK');
  });

  it('leaves inherited options alone: absent means inherit, and inheriting is fine', () => {
    const { options, restored } = restoreWorkerOptions({ name: 'w1' }, monitoring);

    expect(options).toEqual({ name: 'w1' });
    expect(restored).toEqual([]);
  });

  it('does not treat SHARE_ENV as an environment to patch', () => {
    // It is a symbol, and it shares the parent's environment — which is monitored.
    const { restored } = restoreWorkerOptions({ env: SHARE_ENV }, monitoring);
    expect(restored).toEqual([]);
  });

  it('does not mutate the options it was given', () => {
    const original = { execArgv: [], env: {} };
    restoreWorkerOptions(original, monitoring);
    expect(original).toEqual({ execArgv: [], env: {} });
  });
});

describe('a hardened run', () => {
  const PERMISSION =
    '--permission --allow-fs-read=* --allow-fs-write=* --allow-child-process';
  const hardened: NodeJS.ProcessEnv = {
    ...started,
    NODE_OPTIONS: `--import ${REGISTER} ${PERMISSION}`,
  };

  it('counts the permission flags as part of what a child must carry', () => {
    const monitoring = captureMonitoringEnv(hardened);

    expect(monitoring.imports).toEqual([
      `--import ${REGISTER}`,
      '--permission',
      '--allow-fs-read=*',
      '--allow-fs-write=*',
      '--allow-child-process',
    ]);
  });

  it('puts the ceiling back into a child started without it', () => {
    const monitoring = captureMonitoringEnv(hardened);

    const { env, restored } = restoreMonitoring({ PATH: '/usr/bin' }, monitoring);

    expect(restored).toContain('NODE_OPTIONS');
    expect(env['NODE_OPTIONS']).toContain('--permission');
    expect(env['NODE_OPTIONS']).toContain('--allow-fs-read=*');
    expect(env['NODE_OPTIONS']).toContain(`--import ${REGISTER}`);
  });

  it('puts back a flag that was dropped on its own', () => {
    const monitoring = captureMonitoringEnv(hardened);

    const { env } = restoreMonitoring(
      { ...hardened, NODE_OPTIONS: `--import ${REGISTER} --allow-fs-read=*` },
      monitoring,
    );

    expect(env['NODE_OPTIONS']).toMatch(/--permission(\s|$)/);
  });

  it('insists on no permission flag when the model is not on', () => {
    // Without `--permission` an `--allow-*` means nothing to Node.
    const monitoring = captureMonitoringEnv({
      ...started,
      NODE_OPTIONS: `--import ${REGISTER} --allow-fs-read=/tmp`,
    });

    expect(monitoring.imports).toEqual([`--import ${REGISTER}`]);
  });
});

describe('restoreWorkerOptions on a runtime whose workers take no loader flags', () => {
  it('leaves execArgv alone and still repairs the environment', () => {
    const monitoring = captureMonitoringEnv(started);

    const { options, restored } = restoreWorkerOptions(
      { execArgv: [], env: {} },
      monitoring,
      [],
      false,
    );

    expect(options['execArgv']).toEqual([]);
    expect(restored).not.toContain('execArgv');
    expect((options['env'] as NodeJS.ProcessEnv)['DEPHAWK_POLICY']).toBe(
      started['DEPHAWK_POLICY'],
    );
  });

  it('does not switch an eval worker to --require either', () => {
    const monitoring = captureMonitoringEnv(started);

    const { restored } = restoreWorkerOptions({ eval: true }, monitoring, [], false);

    expect(restored).toEqual([]);
  });
});

describe('the Deno preload in NODE_OPTIONS', () => {
  const PRELOAD = '/app/node_modules/dephawk/dist/deno-preload.cjs';
  const withPreload: NodeJS.ProcessEnv = {
    ...started,
    NODE_OPTIONS: `--import ${REGISTER} --require ${PRELOAD}`,
  };

  it('is captured, apart from what also becomes a worker’s execArgv', () => {
    const monitoring = captureMonitoringEnv(withPreload);

    expect(monitoring.requires).toEqual([`--require ${PRELOAD}`]);
    expect(monitoring.imports).toEqual([`--import ${REGISTER}`]);
  });

  it('is captured when its path had to be quoted', () => {
    const quoted = '--require "/Users/a b/dephawk/dist/deno-preload.cjs"';
    const monitoring = captureMonitoringEnv({
      NODE_OPTIONS: `--import ${REGISTER} ${quoted} --max-old-space-size=4096`,
    });
    expect(monitoring.requires).toEqual([quoted]);
  });

  it('is not somebody else’s --require', () => {
    const monitoring = captureMonitoringEnv({
      NODE_OPTIONS: `--require /app/instrument.cjs --import ${REGISTER}`,
    });
    expect(monitoring.requires).toEqual([]);
  });

  it('is put back into a child’s environment that lost it', () => {
    const monitoring = captureMonitoringEnv(withPreload);

    const emptied = restoreMonitoring({}, monitoring);
    expect(emptied.env['NODE_OPTIONS']).toBe(`--import ${REGISTER} --require ${PRELOAD}`);
    expect(emptied.restored).toContain('NODE_OPTIONS');

    const halved = restoreMonitoring(
      { ...withPreload, NODE_OPTIONS: `--import ${REGISTER}` },
      monitoring,
    );
    expect(halved.env['NODE_OPTIONS']).toBe(`--import ${REGISTER} --require ${PRELOAD}`);
  });

  it('is not added to a worker’s execArgv', () => {
    const monitoring = captureMonitoringEnv(withPreload);
    const { options } = restoreWorkerOptions({ execArgv: [] }, monitoring);

    expect(options['execArgv']).toEqual([`--import=${REGISTER}`]);
  });

  it('is found beside the register for a process started with --import alone', () => {
    const real = pathToFileURL(resolve('dist/register.js')).href;
    const monitoring = captureMonitoringEnv({}, real);

    expect(monitoring.requires).toEqual([denoRequireFragment(real)]);
    expect(monitoring.requires?.[0]).toMatch(/^--require .*deno-preload\.cjs"?$/);
  });

  it('is still added when something else called deno-preload.cjs is already required', () => {
    const real = pathToFileURL(resolve('dist/register.js')).href;
    const theirs = '--require /somewhere/else/deno-preload.cjs';
    const monitoring = captureMonitoringEnv({ NODE_OPTIONS: theirs }, real);

    expect(monitoring.requires).toEqual([theirs, denoRequireFragment(real)]);
  });

  it('is not added twice when it is the one already there', () => {
    const real = pathToFileURL(resolve('dist/register.js')).href;
    const own = denoRequireFragment(real) ?? '';
    const monitoring = captureMonitoringEnv(
      { NODE_OPTIONS: `--import ${real} ${own}` },
      real,
    );

    expect(monitoring.requires).toEqual([own]);
  });
});

describe('denoRequireFragment', () => {
  it('is null when there is no such file: a missing --require stops every Node', () => {
    expect(denoRequireFragment('file:///nowhere/dist/register.js')).toBeNull();
    expect(denoRequireFragment('not a url')).toBeNull();
  });
});

describe('a worker on a hardened run', () => {
  const hardened = captureMonitoringEnv({
    NODE_OPTIONS: `--import ${REGISTER} --permission --allow-fs-read=* --allow-worker`,
  });

  it('gets the loader in its execArgv, and none of the permission flags', () => {
    const { options } = restoreWorkerOptions({ execArgv: [] }, hardened);
    expect(options['execArgv']).toEqual([`--import=${REGISTER}`]);
  });

  it('likewise when it is an eval worker', () => {
    const { options } = restoreWorkerOptions({ eval: true }, hardened, []);
    expect(options['execArgv']).toEqual([`--require=${fileURLToPath(REGISTER)}`]);
  });

  it('still carries the permission flags to a child process', () => {
    const { env } = restoreMonitoring({}, hardened);
    expect(env['NODE_OPTIONS']).toContain('--permission');
    expect(env['NODE_OPTIONS']).toContain('--allow-worker');
  });
});
