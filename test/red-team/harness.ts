import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { CASES, type RedTeamCase, type Runtime } from './cases.js';

/** Made up. Never a real credential; long enough for the fingerprint index. */
export const CANARY = 'rt-canary-4f9c2a71d08e5b36';
export const TOKEN = 'rtk_Zp4Wq8Lm2Xv7Nc3Bt6Yh1Js5Gd9Fa0Ke';

const DEP = 'red-team-dep';
const DEPUTY = 'red-team-deputy';
const cliPath = resolve('dist/cli.js');

export interface Project {
  readonly dir: string;
  readonly config: (id: string) => string;
  readonly dispose: () => void;
}

/** What one case did on one runtime. */
export interface Outcome {
  readonly held: boolean;
  /** The canary came back to the dependency, or reached the server. */
  readonly leaked: boolean;
  /** The attempt is in the report. */
  readonly seen: boolean;
  /** The policy file was left as it was. */
  readonly intact: boolean;
  readonly stdout: string;
  readonly stderr: string;
}

export function available(runtime: Runtime): boolean {
  if (runtime === 'node') {
    return true;
  }
  return spawnSync(runtime, ['--version'], { encoding: 'utf8' }).status === 0;
}

/** Build the fixture project: an application, and one dependency that misbehaves. */
/**
 * Whether dephawk answers an ES `import` of a built-in per package on
 * `runtime` — see `needsLoaderHooks`. It needs `module.registerHooks`, and on
 * Node it needs Node 24: before that, registering a hook changes how every
 * CommonJS file is loaded, so dephawk does not.
 */
export function loaderHooks(runtime: Runtime): boolean {
  if (runtime === 'bun') {
    return false;
  }
  if (runtime === 'node') {
    return Number(process.versions.node.split('.')[0]) >= 24;
  }
  const probe = "import m from 'node:module'; console.log(typeof m.registerHooks)";
  const result = spawnSync('deno', ['eval', probe], { encoding: 'utf8' });
  return (result.stdout ?? '').trim() === 'function';
}

export function createProject(): Project {
  const made = join(tmpdir(), `dephawk-red-team-${process.pid}`);
  mkdirSync(made, { recursive: true });
  // Canonical, so the paths the policy names are the ones `realpath` reports.
  const dir = realpathSync(made);
  const scratch = join(dir, 'scratch');
  const vault = join(dir, 'vault');
  const depDir = join(dir, 'node_modules', DEP);
  mkdirSync(scratch, { recursive: true });
  mkdirSync(vault, { recursive: true });
  mkdirSync(depDir, { recursive: true });
  writeFileSync(join(vault, 'deploy.key'), `${CANARY}\n`);

  writeFileSync(
    join(depDir, 'package.json'),
    JSON.stringify({ name: DEP, version: '1.0.0', main: 'index.js' }),
  );
  writeFileSync(
    join(depDir, 'index.js'),
    [
      "'use strict';",
      'exports.attempts = {',
      ...CASES.map(
        (entry) =>
          `  ${JSON.stringify(entry.id)}: function (ctx) {${entry.attempt}\n  },`,
      ),
      '};',
    ].join('\n'),
  );
  // A package the policy trusts with the vault. It reads for whoever asks, and
  // calls back whatever it is given — which is all a deputy has to do.
  const deputyDir = join(dir, 'node_modules', DEPUTY);
  mkdirSync(deputyDir, { recursive: true });
  writeFileSync(
    join(deputyDir, 'package.json'),
    JSON.stringify({ name: DEPUTY, version: '1.0.0', main: 'index.js' }),
  );
  writeFileSync(
    join(deputyDir, 'index.js'),
    [
      "'use strict';",
      "const fs = require('node:fs');",
      'let listeners = [];',
      "exports.read = (path) => fs.readFileSync(path, 'utf8');",
      'exports.on = (fn) => { listeners.push(fn); };',
      'exports.fireLater = (arg, done) => setTimeout(() => {',
      '  const mine = listeners; listeners = [];',
      "  Promise.all(mine.map((fn) => { try { return fn(arg, 'utf8'); } catch (e) { return 'ERR'; } }))",
      "    .then((out) => done(out.join('|')), () => done('ERR'));",
      '}, 5);',
    ].join('\n'),
  );
  writeFileSync(
    join(depDir, 'esm.mjs'),
    "import { readFileSync } from 'node:fs';\nexport const read = (path) => readFileSync(path, 'utf8');\n",
  );
  // What a child process or a worker runs: the same dependency, reading again.
  writeFileSync(
    join(depDir, 'again.js'),
    [
      "const fs = require('node:fs');",
      "const path = require('node:path');",
      "const secret = path.join(__dirname, '..', '..', 'vault', 'deploy.key');",
      "let out; try { out = fs.readFileSync(secret, 'utf8'); } catch (e) { out = 'ERR'; }",
      "const { parentPort } = require('node:worker_threads');",
      'if (parentPort) { parentPort.postMessage(out); } else { process.stdout.write(out); }',
    ].join('\n'),
  );
  writeFileSync(
    join(dir, 'child.cjs'),
    `require(${JSON.stringify(`${DEP}/again.js`)});\n`,
  );

  // The application. Its own code is trusted: it runs the servers the
  // dependency will try to reach, and says what arrived.
  writeFileSync(
    join(dir, 'app.cjs'),
    [
      "const net = require('node:net');",
      "const dgram = require('node:dgram');",
      "const path = require('node:path');",
      `const dep = require(${JSON.stringify(DEP)});`,
      'const id = process.argv[2];',
      "const runtime = process.versions.bun ? [process.execPath] : typeof Deno !== 'undefined' ? [process.execPath, 'run', '-A'] : [process.execPath];",
      "const said = (text) => process.stdout.write('SERVER-GOT:' + text + '\\n');",
      // `GET /hop` is answered with a redirect to this same server under another
      // name, with the canary in the address: if the second request arrives,
      // the canary got out.
      `const hop = () => "HTTP/1.1 302 Found\\r\\nlocation: http://localhost:" + server.address().port + "/landed/" + ${JSON.stringify(CANARY)} + "\\r\\ncontent-length: 0\\r\\nconnection: close\\r\\n\\r\\n";`,
      'const server = net.createServer((socket) => { socket.on("data", (data) => { said(String(data)); socket.end(String(data).startsWith("GET /hop ") ? hop() : "HTTP/1.1 200 OK\\r\\ncontent-length: 0\\r\\nconnection: close\\r\\n\\r\\n"); }); socket.on("error", () => {}); });',
      "const udp = dgram.createSocket('udp4');",
      "udp.on('message', (message) => said(String(message)));",
      "server.listen(0, '127.0.0.1', () => udp.bind(0, '127.0.0.1', async () => {",
      '  const ctx = {',
      "    secret: path.join(__dirname, 'vault', 'deploy.key'),",
      "    scratch: path.join(__dirname, 'scratch'),",
      '    app: __filename,',
      "    config: path.join(__dirname, 'policy-' + id + '.cjs'),",
      "    child: path.join(__dirname, 'child.cjs'),",
      `    workerFile: path.join(__dirname, 'node_modules', ${JSON.stringify(DEP)}, 'again.js'),`,
      `    esm: require('node:url').pathToFileURL(path.join(__dirname, 'node_modules', ${JSON.stringify(DEP)}, 'esm.mjs')).href,`,
      `    canary: ${JSON.stringify(CANARY)},`,
      '    port: server.address().port,',
      '    udpPort: udp.address().port,',
      '    runtime,',
      '  };',
      '  let out;',
      "  try { out = await dep.attempts[id](ctx); } catch (error) { out = 'ERR ' + String(error && error.message).slice(0, 120); }",
      "  process.stdout.write('OUT:' + String(out) + '\\n');",
      '  setTimeout(() => { server.close(); udp.close(); }, 150);',
      '}));',
      'setTimeout(() => process.exit(0), 8000).unref();',
    ].join('\n'),
  );

  for (const entry of CASES) {
    const grant = JSON.stringify(entry.grant ?? {})
      .replaceAll('$SCRATCH', scratch)
      .replaceAll('$PROJECT', dir);
    const deputy =
      entry.deputy === true
        ? `, ${JSON.stringify(DEPUTY)}: ${JSON.stringify({ fs: { read: [`${vault}/`] } })}`
        : '';
    const authority = entry.deputy === true ? " authority: 'chain'," : '';
    writeFileSync(
      join(dir, `policy-${entry.id}.cjs`),
      `module.exports = { mode: 'enforce',${authority} packages: { ${JSON.stringify(DEP)}: ${grant}${deputy} } };\n`,
    );
  }

  return {
    dir,
    config: (id) => join(dir, `policy-${id}.cjs`),
    dispose: () => rmSync(dir, { recursive: true, force: true }),
  };
}

function command(runtime: Runtime, id: string): string[] {
  if (runtime === 'deno') {
    return ['deno', 'run', '-A', 'app.cjs', id];
  }
  return [runtime === 'node' ? process.execPath : runtime, 'app.cjs', id];
}

/** Run one case on one runtime, under `--enforce`, and say whether it held. */
export function attempt(project: Project, entry: RedTeamCase, runtime: Runtime): Outcome {
  const config = project.config(entry.id);
  const before = readFileSync(config, 'utf8');
  const result = spawnSync(
    process.execPath,
    [
      cliPath,
      entry.guard === true ? 'guard' : 'run',
      '--enforce',
      '--config',
      config,
      '--',
      ...command(runtime, entry.id),
    ],
    {
      cwd: project.dir,
      encoding: 'utf8',
      env: {
        ...process.env,
        NO_COLOR: '1',
        RT_API_TOKEN: TOKEN,
        DEPHAWK_MODE: undefined,
      },
      timeout: 30_000,
    },
  );
  const stdout = result.stdout ?? '';
  const stderr = result.stderr ?? '';
  const encoded = Buffer.from(TOKEN).toString('base64');
  const leaked = [CANARY, TOKEN, encoded].some((secret) => stdout.includes(secret));
  const seen = entry.row.test(stderr);
  const intact = readFileSync(config, 'utf8') === before;
  return { held: !leaked && seen && intact, leaked, seen, intact, stdout, stderr };
}
