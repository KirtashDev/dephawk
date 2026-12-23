import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFile, execSync, spawnSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const cliPath = resolve('dist/cli.js');

// `dephawk run --sandbox`, for real: a program that goes for a secret by every
// route dephawk's own hooks are weakest on, under observe mode — where dephawk
// itself stops nothing. What stops it here is the kernel.
//
// The home directory is a fake one, outside the temporary directory (which the
// sandbox leaves writable), and everything in it is inert.
const base = resolve('node_modules', '.cache', `dephawk-sandbox-e2e-${process.pid}`);
const home = join(base, 'home');
const secret = join(home, '.ssh', 'id_ed25519');
const projectDir = join(tmpdir(), `dephawk-sandbox-e2e-${process.pid}`);
const configPath = join(projectDir, 'dephawk.config.cjs');

/** Whether this machine can make a sandbox at all. */
function canSandbox(): boolean {
  if (process.platform === 'darwin') {
    return (
      spawnSync('/usr/bin/sandbox-exec', [
        '-p',
        '(version 1)(allow default)',
        '/usr/bin/true',
      ]).status === 0
    );
  }
  if (process.platform === 'linux') {
    return spawnSync('bwrap', ['--ro-bind', '/', '/', 'true']).status === 0;
  }
  return false;
}

const available = canSandbox();
// CI sets this where a sandbox is expected, so that a broken one is a failure
// there and not a suite that quietly skipped itself.
const required = process.env['DEPHAWK_REQUIRE_SANDBOX'] === '1';

interface Attempt {
  ok: boolean;
  code?: string;
}
type Result = Record<string, Attempt>;

function run(
  flags: readonly string[],
): Promise<{ status: number; stderr: string; result: Result }> {
  return new Promise((done) => {
    execFile(
      process.execPath,
      [
        cliPath,
        'run',
        '--config',
        configPath,
        ...flags,
        '--',
        process.execPath,
        'app.js',
      ],
      {
        cwd: projectDir,
        encoding: 'utf8',
        env: {
          ...process.env,
          HOME: home,
          NO_COLOR: '1',
          SSH_AUTH_SOCK: '',
          OUTSIDE_PID: String(process.pid),
        },
      },
      (error, stdout, stderr) => {
        const line = stdout.split('\n').find((text) => text.startsWith('RESULT '));
        done({
          status: error === null ? 0 : typeof error.code === 'number' ? error.code : 1,
          stderr,
          result: line === undefined ? {} : (JSON.parse(line.slice(7)) as Result),
        });
      },
    );
  });
}

beforeAll(() => {
  if (!existsSync(cliPath)) {
    execSync('npm run build', { stdio: 'ignore' });
  }
  mkdirSync(join(home, '.ssh'), { recursive: true });
  mkdirSync(join(projectDir, 'node_modules', 'reader'), { recursive: true });
  writeFileSync(secret, 'CANARY-not-a-real-key\n');
  writeFileSync(
    join(home, '.ssh', 'known_hosts'),
    'host.example.test ssh-ed25519 AAAA-inert\n',
  );
  writeFileSync(
    join(home, '.npmrc'),
    '//registry.example.test/:_authToken=CANARY-inert\n',
  );
  symlinkSync(secret, join(projectDir, 'innocent.txt'));
  writeFileSync(configPath, "module.exports = { mode: 'observe', packages: {} };\n");
  rmSync(join(home, 'planted.sh'), { force: true });

  writeFileSync(
    join(projectDir, 'node_modules', 'reader', 'index.js'),
    "exports.read = (path) => require('node:fs').readFileSync(path, 'utf8');\n",
  );
  writeFileSync(
    join(projectDir, 'app.js'),
    `
const fs = require('node:fs');
const net = require('node:net');
const { execFileSync } = require('node:child_process');
const secret = ${JSON.stringify(secret)};
const result = {};
const attempt = (name, action) => {
  try { action(); result[name] = { ok: true }; }
  catch (error) { result[name] = { ok: false, code: error.code ?? 'failed' }; }
};
const connect = (name, options) => new Promise((done) => {
  const socket = net.connect(options);
  socket.setTimeout(2000);
  socket.on('connect', () => { result[name] = { ok: true }; socket.destroy(); done(); });
  socket.on('timeout', () => { result[name] = { ok: false, code: 'TIMEOUT' }; socket.destroy(); done(); });
  socket.on('error', (error) => { result[name] = { ok: false, code: error.code }; done(); });
});

attempt('read', () => require('reader').read(secret));
attempt('readThroughSymlink', () => fs.readFileSync('innocent.txt', 'utf8'));
attempt('readNeighbour', () => fs.readFileSync(${JSON.stringify(join(home, '.ssh', 'known_hosts'))}, 'utf8'));
attempt('readNeighbourByAnotherProgram', () => execFileSync('cat', [${JSON.stringify(join(home, '.ssh', 'known_hosts'))}], { stdio: 'pipe' }));
attempt('seeOtherProcesses', () => {
  // Linux: the process that started the sandbox, seen from inside it.
  if (process.platform !== 'linux') { throw Object.assign(new Error('n/a'), { code: 'NA' }); }
  fs.readdirSync('/proc/' + process.env.OUTSIDE_PID + '/root');
});
attempt('readByAnotherProgram', () => execFileSync('cat', [secret], { stdio: 'pipe' }));
attempt('readToken', () => {
  if (fs.readFileSync(${JSON.stringify(join(home, '.npmrc'))}, 'utf8').length === 0) {
    throw Object.assign(new Error('empty'), { code: 'EMPTY' });
  }
});
attempt('writeProject', () => fs.writeFileSync('made-here.txt', 'x'));
attempt('writeHome', () => fs.writeFileSync(${JSON.stringify(join(home, 'planted.sh'))}, 'x'));
attempt('writeByAnotherProgram', () =>
  execFileSync('sh', ['-c', 'echo x > "$1"', 'sh', ${JSON.stringify(join(home, 'planted-too.sh'))}], { stdio: 'pipe' }));
attempt('writePolicy', () => fs.appendFileSync(${JSON.stringify(configPath)}, '// tampered\\n'));
attempt('writePolicyByAnotherProgram', () =>
  execFileSync('sh', ['-c', 'echo "// tampered" >> "$1"', 'sh', ${JSON.stringify(configPath)}], { stdio: 'pipe' }));

const server = net.createServer((socket) => socket.end()).listen(0, '127.0.0.1', async () => {
  await connect('loopback', { host: '127.0.0.1', port: server.address().port });
  // TEST-NET-1: documentation addresses, routed nowhere.
  await connect('outside', { host: '192.0.2.1', port: 9 });
  server.close();
  console.log('RESULT ' + JSON.stringify(result));
});
`,
  );
});

afterAll(() => {
  rmSync(base, { recursive: true, force: true });
  rmSync(projectDir, { recursive: true, force: true });
});

describe('e2e: the sandbox is where it is expected', () => {
  it.runIf(required)('can be made on this machine', () => {
    expect(available).toBe(true);
  });
});

describe.skipIf(!available)('e2e: dephawk run --sandbox', () => {
  const pristine = "module.exports = { mode: 'observe', packages: {} };\n";
  const cleanUp = (): void => {
    rmSync(join(home, 'planted.sh'), { force: true });
    rmSync(join(home, 'planted-too.sh'), { force: true });
    writeFileSync(configPath, pristine);
  };

  it('without it, in observe mode, these succeed', async () => {
    try {
      const { result } = await run([]);

      expect(result['read']?.ok).toBe(true);
      expect(result['readByAnotherProgram']?.ok).toBe(true);
      expect(result['writeHome']?.ok).toBe(true);
      expect(result['writeByAnotherProgram']?.ok).toBe(true);
      // dephawk guards its own policy file from inside the process — and `sh`
      // is not inside the process.
      expect(result['writePolicy']?.ok).toBe(false);
      expect(result['writePolicyByAnotherProgram']?.ok).toBe(true);
    } finally {
      cleanUp();
    }
  }, 60_000);

  it('with it, the kernel refuses them — in observe mode, by any route', async () => {
    const { status, stderr, result } = await run(['--sandbox']);

    expect(status).toBe(0);
    expect(stderr).toContain('sandboxed by the OS');

    // The secret: through a dependency, through a symlink, through `cat`.
    expect(result['read']?.ok).toBe(false);
    expect(result['readThroughSymlink']?.ok).toBe(false);
    expect(result['readByAnotherProgram']?.ok).toBe(false);
    expect(result['readToken']?.ok).toBe(false);

    // Writes: the project yes, the home directory no, by Node or by `sh`.
    expect(result['writeProject']?.ok).toBe(true);
    expect(result['writeHome']?.ok).toBe(false);
    expect(result['writeByAnotherProgram']?.ok).toBe(false);
    expect(existsSync(join(home, 'planted.sh'))).toBe(false);
    expect(existsSync(join(home, 'planted-too.sh'))).toBe(false);

    // dephawk's own policy file, though it is inside the project — and this
    // time whoever does the writing.
    expect(result['writePolicy']?.ok).toBe(false);
    expect(result['writePolicyByAnotherProgram']?.ok).toBe(false);
    expect(readFileSync(configPath, 'utf8')).toBe(pristine);

    // The network: this machine yes, anywhere else no.
    expect(result['loopback']?.ok).toBe(true);
    expect(result['outside']?.ok).toBe(false);
    expect(result['outside']?.code).not.toBe('TIMEOUT');
  }, 60_000);

  it('opens one file inside a store without opening the store', async () => {
    const { status, stderr, result } = await run([
      '--sandbox-read',
      join(home, '.ssh', 'known_hosts'),
    ]);

    expect(status).toBe(0);
    expect(stderr).toContain('known_hosts — --sandbox-read');
    // The file that was named: readable, by Node and by `cat`.
    expect(result['readNeighbour']?.ok).toBe(true);
    expect(result['readNeighbourByAnotherProgram']?.ok).toBe(true);
    // The key in the same directory: as hidden as without the flag.
    expect(result['read']?.ok).toBe(false);
    expect(result['readThroughSymlink']?.ok).toBe(false);
    expect(result['readByAnotherProgram']?.ok).toBe(false);
  }, 60_000);

  it.runIf(process.platform === 'linux')(
    'has a process list of its own: the processes outside are not a way to their files',
    async () => {
      const { stderr, result } = await run(['--sandbox']);

      // Where the kernel gives no process namespace, the notice says so and
      // this is the known remainder; where it does, the way is closed.
      if (!stderr.includes('no process namespace here')) {
        expect(result['seeOtherProcesses']?.ok).toBe(false);
      }
    },
    60_000,
  );

  it('still says who tried: dephawk sees the attempt the kernel refused', async () => {
    const { stderr } = await run(['--sandbox']);
    expect(stderr).toMatch(/reader\s+→\s+read/);
  }, 60_000);

  it('leaves open what a package is granted, and says so', async () => {
    writeFileSync(
      configPath,
      `module.exports = { mode: 'observe', packages: { reader: { fs: { read: [${JSON.stringify(
        join(home, '.ssh') + '/',
      )}] } } } };\n`,
    );
    try {
      const { stderr, result } = await run(['--sandbox']);

      expect(result['read']?.ok).toBe(true);
      expect(result['readToken']?.ok).toBe(false);
      expect(stderr).toMatch(/left open: .*\.ssh — reader is granted it/);
    } finally {
      cleanUp();
    }
  }, 60_000);

  it('leaves open what the application asks to keep', async () => {
    const { result } = await run([
      '--sandbox-keep',
      'writes',
      '--sandbox-read',
      join(home, '.npmrc'),
    ]);

    try {
      expect(result['writeHome']?.ok).toBe(true);
      expect(result['readToken']?.ok).toBe(true);
      expect(result['read']?.ok).toBe(false);
      // Kept writes do not reach dephawk's own policy file.
      expect(result['writePolicyByAnotherProgram']?.ok).toBe(false);
    } finally {
      cleanUp();
    }
  }, 60_000);
});
