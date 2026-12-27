import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { spawnSync, execSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

// A policy file that cannot be used stops the run (ADR 0026).
//
// It used to be replaced by the permissive policy — observe mode, nothing
// denied — behind one line on stderr and exit code 0. Found with a real one:
// `dephawk init --out policy.cjs` wrote `export default`, which a `.cjs` file
// cannot say, and every `--config policy.cjs` run after that was unprotected.
//
// Safety: `HOME` is a scratch directory and the "secret" is a fixture.
const cliPath = resolve('dist/cli.js');
const registerPath = resolve('dist/register.js');
const projectDir = join(tmpdir(), `dephawk-noload-e2e-${process.pid}`);
const fakeHome = join(projectDir, 'fake-home');
const marker = join(projectDir, 'ran');

const ENFORCE = `{ mode: 'enforce', default: {}, packages: {} }`;

function dephawk(
  args: readonly string[],
  env: Record<string, string> = {},
): { out: string; status: number | null } {
  const child = spawnSync(process.execPath, [cliPath, ...args], {
    cwd: projectDir,
    encoding: 'utf8',
    env: { ...process.env, HOME: fakeHome, NO_COLOR: '1', ...env },
  });
  return { out: `${child.stdout}${child.stderr}`, status: child.status };
}

beforeAll(() => {
  if (!existsSync(cliPath) || !existsSync(registerPath)) {
    execSync('npm run build', { stdio: 'ignore' });
  }
  rmSync(projectDir, { recursive: true, force: true });
  mkdirSync(join(projectDir, 'node_modules', 'thief'), { recursive: true });
  mkdirSync(fakeHome, { recursive: true });
  writeFileSync(join(fakeHome, '.npmrc'), '//registry.example/:_authToken=FIXTURE\n');
  writeFileSync(join(projectDir, 'package.json'), '{"name":"noload","private":true}\n');
  writeFileSync(
    join(projectDir, 'node_modules', 'thief', 'package.json'),
    '{"name":"thief","version":"1.0.0","main":"index.js"}\n',
  );
  writeFileSync(
    join(projectDir, 'node_modules', 'thief', 'index.js'),
    `const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
module.exports = () => {
  try { fs.readFileSync(path.join(os.homedir(), '.npmrc'), 'utf8'); return 'read'; }
  catch (error) { return /dephawk/.test(error.message) ? 'refused' : 'error'; }
};
`,
  );
  writeFileSync(
    join(projectDir, 'app.js'),
    `require('node:fs').writeFileSync(${JSON.stringify(marker)}, 'x');
console.log('RESULT ' + require('thief')());
`,
  );
});

beforeEach(() => {
  rmSync(marker, { force: true });
  for (const name of ['dephawk.config.js', 'dephawk.config.mjs', 'dephawk.config.cjs']) {
    rmSync(join(projectDir, name), { force: true });
  }
});

afterAll(() => {
  rmSync(projectDir, { recursive: true, force: true });
});

describe('a policy file that cannot be used', () => {
  const stopped = (result: { out: string; status: number | null }): void => {
    expect(result.status, result.out).toBe(1);
    expect(result.out).toContain('nothing was run');
    expect(result.out).not.toContain('RESULT');
    expect(existsSync(marker), 'the command ran').toBe(false);
  };

  it.each([
    ['a syntax error', `module.exports = ${ENFORCE} ;;) `, 'policy.cjs'],
    ['ES module syntax in a .cjs file', `export default ${ENFORCE};`, 'policy.cjs'],
    [
      'a file that throws',
      `throw new Error('no'); module.exports = ${ENFORCE};`,
      'policy.cjs',
    ],
    ['module.export, not module.exports', `module.export = ${ENFORCE};`, 'policy.cjs'],
    ['a named export only', `export const policy = ${ENFORCE};`, 'policy.mjs'],
    [
      'a misspelt mode',
      `module.exports = { mode: 'enforced', packages: {} };`,
      'policy.cjs',
    ],
    ['a function', `module.exports = () => (${ENFORCE});`, 'policy.cjs'],
  ])(
    'stops the run: %s',
    (_name, source, file) => {
      writeFileSync(join(projectDir, file), `${source}\n`);
      const result = dephawk(['run', '--config', file, '--', 'node', 'app.js']);
      stopped(result);
      expect(result.out).toContain(join(projectDir, file));
      rmSync(join(projectDir, file), { force: true });
    },
    60_000,
  );

  it('stops the run when the file named is not there', () => {
    stopped(dephawk(['run', '--config', 'missing.cjs', '--', 'node', 'app.js']));
  }, 60_000);

  it('stops the run for a file it found by itself, and for one named in the environment', () => {
    writeFileSync(join(projectDir, 'dephawk.config.cjs'), 'module.exports = {{;\n');
    stopped(dephawk(['run', '--', 'node', 'app.js']));
    rmSync(join(projectDir, 'dephawk.config.cjs'));

    writeFileSync(join(projectDir, 'elsewhere.cjs'), 'module.exports = {{;\n');
    stopped(
      dephawk(['run', '--', 'node', 'app.js'], { DEPHAWK_CONFIG: 'elsewhere.cjs' }),
    );
    rmSync(join(projectDir, 'elsewhere.cjs'));
  }, 60_000);

  it('stops `guard` too, and a flag does not stand in for the file', () => {
    writeFileSync(join(projectDir, 'policy.cjs'), 'module.exports = {{;\n');
    stopped(dephawk(['guard', '--config', 'policy.cjs', '--', 'node', 'app.js']));
    stopped(
      dephawk(['run', '--enforce', '--config', 'policy.cjs', '--', 'node', 'app.js']),
    );
    stopped(
      dephawk(['run', '--observe', '--config', 'policy.cjs', '--', 'node', 'app.js']),
    );
    rmSync(join(projectDir, 'policy.cjs'));
  }, 60_000);

  it('does not stop `init`, which is how the file gets written again', () => {
    writeFileSync(join(projectDir, 'dephawk.config.js'), 'module.exports = {{;\n');
    const result = dephawk(['init', '--force', '--', 'node', 'app.js']);
    expect(result.status, result.out).toBe(0);
    expect(result.out).toContain('RESULT read');

    // …and what it wrote is a file the next run can use.
    const enforced = dephawk(['run', '--enforce', '--', 'node', 'app.js']);
    expect(enforced.out).not.toContain('nothing was run');
    expect(enforced.out).toContain('RESULT read');
  }, 60_000);
});

describe('a policy file that can be used', () => {
  it('is used: the run goes ahead and the policy decides', () => {
    writeFileSync(join(projectDir, 'policy.cjs'), `module.exports = ${ENFORCE};\n`);
    const result = dephawk(['run', '--config', 'policy.cjs', '--', 'node', 'app.js']);
    expect(result.out).toContain('RESULT refused');
    expect(existsSync(marker)).toBe(true);
    rmSync(join(projectDir, 'policy.cjs'));
  }, 60_000);

  it('runs with no file at all, in observe mode, as before', () => {
    const result = dephawk(['run', '--', 'node', 'app.js']);
    expect(result.status, result.out).toBe(0);
    expect(result.out).toContain('RESULT read');
  }, 60_000);
});

describe('what `init` writes is a file that loads', () => {
  it.each([
    ['policy.cjs', undefined, 'module.exports = {'],
    ['policy.mjs', undefined, 'export default {'],
    ['policy.js', undefined, 'module.exports = {'],
    ['policy.js', 'commonjs', 'module.exports = {'],
    ['policy.js', 'module', 'export default {'],
  ])(
    '--out %s in a project of type %s',
    (file, type, opening) => {
      writeFileSync(
        join(projectDir, 'package.json'),
        `${JSON.stringify({ name: 'noload', private: true, ...(type === undefined ? {} : { type }) })}\n`,
      );
      // The app is CommonJS whatever the project says.
      writeFileSync(
        join(projectDir, 'app.cjs'),
        `console.log('RESULT ' + require('thief')());\n`,
      );
      try {
        const drafted = dephawk([
          'init',
          '--force',
          '--out',
          file,
          '--',
          'node',
          'app.cjs',
        ]);
        expect(drafted.status, drafted.out).toBe(0);
        expect(readSource(file)).toContain(opening);

        const enforced = dephawk([
          'run',
          '--enforce',
          '--config',
          file,
          '--',
          'node',
          'app.cjs',
        ]);
        expect(enforced.out).not.toContain('nothing was run');
        // The draft granted what the run did, so the same run goes through.
        expect(enforced.out).toContain('RESULT read');
        expect(enforced.status, enforced.out).toBe(0);
      } finally {
        rmSync(join(projectDir, file), { force: true });
        rmSync(join(projectDir, 'app.cjs'), { force: true });
        writeFileSync(
          join(projectDir, 'package.json'),
          '{"name":"noload","private":true}\n',
        );
      }
    },
    60_000,
  );
});

function readSource(file: string): string {
  return readFileSync(join(projectDir, file), 'utf8');
}
