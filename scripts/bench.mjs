#!/usr/bin/env node
/**
 * Overhead benchmark: what does attaching dephawk cost a process?
 *
 * Measured rather than assumed — the fs interceptor was once nearly rejected on
 * a guess about call volume that a measurement disproved. This runs the same
 * workload bare and under dephawk, on every runtime found on PATH, and prints
 * the difference:
 *
 *   - cold start   wall time of a process that does nothing
 *   - per call     ns/op for the paths a dependency actually exercises
 *   - memory       RSS and heap after the workload
 *
 * The workload lives in a throwaway project with a real `node_modules/<pkg>`,
 * because the expensive part of dephawk is attribution: a call made from
 * application code takes a different (cheaper) path than one a dependency
 * makes, and only the second is what a monitored program pays for.
 *
 *   node scripts/bench.mjs                      # every runtime on PATH
 *   node scripts/bench.mjs --runtimes node,bun
 *   node scripts/bench.mjs --json bench.json    # machine-readable copy
 *   node scripts/bench.mjs --quick              # fewer iterations (CI smoke)
 *
 * Needs a build (`npm run build`). Zero dependencies, like the rest of dephawk.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const REGISTER = join(ROOT, 'dist', 'register.js');
const REGISTER_URL = pathToFileURL(REGISTER).href;

const args = process.argv.slice(2);
const flag = (name) => {
  const index = args.indexOf(name);
  return index === -1 ? undefined : args[index + 1];
};
const QUICK = args.includes('--quick');
const JSON_OUT = flag('--json');
const WANTED = (flag('--runtimes') ?? 'node,bun,deno').split(',').map((s) => s.trim());
const COLD_RUNS = QUICK ? 5 : 15;
const SCALE = QUICK ? 0.1 : 1;

if (!existsSync(REGISTER)) {
  console.error('bench: dist/register.js is missing — run `npm run build` first.');
  process.exit(1);
}

/** The dependency whose calls are measured. CommonJS so every runtime loads it alike. */
const DEP_SOURCE = `
'use strict';
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const own = path.join(__dirname, 'package.json');

function time(n, fn) {
  for (let i = 0; i < Math.min(n, 200); i++) fn(); // warm up
  const start = process.hrtime.bigint();
  for (let i = 0; i < n; i++) fn();
  return Number(process.hrtime.bigint() - start) / n;
}

async function timeAsync(n, fn) {
  for (let i = 0; i < Math.min(n, 20); i++) await fn();
  const start = process.hrtime.bigint();
  for (let i = 0; i < n; i++) await fn();
  return Number(process.hrtime.bigint() - start) / n;
}

function request(port) {
  return new Promise((done, fail) => {
    http
      .get({ host: '127.0.0.1', port, path: '/', agent: false }, (res) => {
        res.resume();
        res.on('end', done);
      })
      .on('error', fail);
  });
}

exports.run = async function run(scale) {
  const n = (count) => Math.max(10, Math.round(count * scale));
  const out = {};
  // A mundane file: the pre-filter should wave it through without a capture.
  out['fs.read (mundane)'] = time(n(20000), () => fs.readFileSync(own));
  out['fs.exists (mundane)'] = time(n(50000), () => fs.existsSync(own));
  // A mundane variable: one proxy trap, nothing recorded.
  out['env.read (mundane)'] = time(n(200000), () => process.env.NODE_ENV);
  // A secret-shaped variable: capture + attribute + evaluate + emit, every time.
  out['env.read (secret)'] = time(n(5000), () => process.env.BENCH_TOKEN);
  out['promise.then'] = await timeAsync(n(20000), () => Promise.resolve(1).then((v) => v));
  out['setImmediate'] = await timeAsync(
    n(5000),
    () => new Promise((done) => setImmediate(done)),
  );

  const server = http.createServer((_req, res) => res.end('ok'));
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  const { port } = server.address();
  out['http loopback request'] = await timeAsync(n(300), () => request(port));
  await new Promise((done) => server.close(done));

  // Raw writes to a loopback sink: what scanning outbound data for secrets
  // costs per write and per byte. The environment holds a secret-shaped
  // variable (BENCH_TOKEN), so the scan is live — as it is in any CI job.
  const sink = net.createServer((socket) => socket.resume());
  await new Promise((done) => sink.listen(0, '127.0.0.1', done));
  const client = await new Promise((done) => {
    const socket = net.connect(sink.address().port, '127.0.0.1', () => done(socket));
  });
  const write = (data) => new Promise((done) => client.write(data, done));
  const small = Buffer.alloc(64, 0x61);
  const large = Buffer.alloc(64 * 1024, 0x61);
  const text = 'lorem ipsum dolor sit amet, '.repeat(2341).slice(0, 64 * 1024);
  out['socket.write (64 B)'] = await timeAsync(n(20000), () => write(small));
  out['socket.write (64 KiB bytes)'] = await timeAsync(n(2000), () => write(large));
  out['socket.write (64 KiB string)'] = await timeAsync(n(2000), () => write(text));
  client.destroy();
  await new Promise((done) => sink.close(done));
  return out;
};
`;

const APP_SOURCE = `
'use strict';
const dep = require('bench-dep');
dep.run(Number(process.env.BENCH_SCALE || '1')).then((ops) => {
  const mem = process.memoryUsage();
  process.stdout.write(
    '\\n@@BENCH@@' + JSON.stringify({ ops, rss: mem.rss, heapUsed: mem.heapUsed }) + '\\n',
  );
});
`;

function makeProject() {
  const dir = mkdtempSync(join(tmpdir(), 'dephawk-bench-'));
  const dep = join(dir, 'node_modules', 'bench-dep');
  mkdirSync(dep, { recursive: true });
  writeFileSync(
    join(dep, 'package.json'),
    JSON.stringify({ name: 'bench-dep', version: '1.0.0', main: 'index.js' }),
  );
  writeFileSync(join(dep, 'index.js'), DEP_SOURCE);
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'bench-app' }));
  writeFileSync(join(dir, 'app.cjs'), APP_SOURCE);
  writeFileSync(join(dir, 'empty.cjs'), '');
  return dir;
}

/** How each runtime is started bare, and with dephawk preloaded. */
const RUNTIMES = {
  node: {
    probe: ['node', ['--version']],
    command: (script) => ['node', [script]],
    monitored: (script) => ['node', ['--import', REGISTER_URL, script]],
    env: {},
  },
  bun: {
    probe: ['bun', ['--version']],
    command: (script) => ['bun', [script]],
    monitored: (script) => ['bun', ['--preload', REGISTER, script]],
    // Attribution on Bun needs tail calls off — see runtime-env.ts.
    env: { BUN_JSC_useTailCalls: 'false' },
  },
  deno: {
    probe: ['deno', ['--version']],
    command: (script) => ['deno', ['run', '-A', script]],
    monitored: (script) => ['deno', ['run', '--preload', REGISTER_URL, '-A', script]],
    env: {},
  },
};

function available(name) {
  const [command, probeArgs] = RUNTIMES[name].probe;
  const result = spawnSync(command, probeArgs, { encoding: 'utf8' });
  if (result.status !== 0) {
    return null;
  }
  return result.stdout.split('\n')[0].trim();
}

function baseEnv(extra) {
  const env = {
    ...process.env,
    ...extra,
    BENCH_TOKEN: 'bench-placeholder',
    NO_COLOR: '1',
  };
  // A dephawk-wrapped parent must not leak its own monitoring into the bare run.
  for (const key of Object.keys(env)) {
    if (key.startsWith('DEPHAWK_') || key === 'NODE_OPTIONS' || key === 'BUN_OPTIONS') {
      delete env[key];
    }
  }
  return env;
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

function coldStart(cwd, [command, commandArgs], env) {
  const samples = [];
  for (let i = 0; i < COLD_RUNS; i++) {
    const start = process.hrtime.bigint();
    const result = spawnSync(command, commandArgs, { cwd, env, stdio: 'ignore' });
    if (result.status !== 0) {
      return null;
    }
    samples.push(Number(process.hrtime.bigint() - start) / 1e6);
  }
  return median(samples);
}

function workload(cwd, [command, commandArgs], env) {
  const result = spawnSync(command, commandArgs, {
    cwd,
    env: { ...env, BENCH_SCALE: String(SCALE) },
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  const line = result.stdout?.split('\n').find((l) => l.startsWith('@@BENCH@@'));
  if (result.status !== 0 || line === undefined) {
    return { error: (result.stderr ?? '').trim().split('\n').slice(-3).join(' | ') };
  }
  return JSON.parse(line.slice('@@BENCH@@'.length));
}

/** The three ways a process can be running: without dephawk, and in each mode. */
function variants(runtime, cwd) {
  const spec = RUNTIMES[runtime];
  const sink = join(cwd, 'sink.jsonl');
  return [
    { name: 'bare', make: spec.command, env: baseEnv(spec.env) },
    // `--import dephawk/register`: events kept in memory, report on exit.
    { name: 'standalone', make: spec.monitored, env: baseEnv(spec.env) },
    // What `dephawk run`/`guard` set up: every event streamed to the shared sink.
    {
      name: 'guard sink',
      make: spec.monitored,
      env: { ...baseEnv(spec.env), DEPHAWK_SINK: sink },
    },
  ];
}

const fmtNs = (ns) =>
  ns >= 1e6
    ? `${(ns / 1e6).toFixed(2)} ms`
    : ns >= 1e3
      ? `${(ns / 1e3).toFixed(2)} µs`
      : `${ns.toFixed(0)} ns`;
const fmtMb = (bytes) => `${(bytes / 1024 / 1024).toFixed(1)} MB`;
const delta = (base, value) => {
  if (base === 0) return '';
  const pct = ((value - base) / base) * 100;
  return ` (${pct >= 0 ? '+' : ''}${pct.toFixed(0)}%)`;
};

const report = { date: new Date().toISOString(), quick: QUICK, runtimes: {} };
const project = makeProject();

try {
  for (const runtime of WANTED) {
    if (!(runtime in RUNTIMES)) {
      console.error(`bench: unknown runtime "${runtime}"`);
      continue;
    }
    const version = available(runtime);
    if (version === null) {
      console.log(`\n## ${runtime} — not on PATH, skipped`);
      continue;
    }
    const results = {};
    for (const variant of variants(runtime, project)) {
      results[variant.name] = {
        coldStartMs: coldStart(
          project,
          variant.make(join(project, 'empty.cjs')),
          variant.env,
        ),
        ...workload(project, variant.make(join(project, 'app.cjs')), variant.env),
      };
    }
    report.runtimes[runtime] = { version, results };

    const bare = results['bare'];
    console.log(`\n## ${runtime} ${version}\n`);
    console.log('| metric | bare | standalone | guard sink |');
    console.log('| --- | --- | --- | --- |');
    const row = (label, pick, fmt) => {
      const base = pick(bare);
      const cells = ['standalone', 'guard sink'].map((name) => {
        const value = pick(results[name]);
        if (value === undefined || value === null) {
          return results[name].error !== undefined ? 'failed' : 'n/a';
        }
        return `${fmt(value)}${base === undefined || base === null ? '' : delta(base, value)}`;
      });
      const baseCell = base === undefined || base === null ? 'n/a' : fmt(base);
      console.log(`| ${label} | ${baseCell} | ${cells.join(' | ')} |`);
    };
    row(
      'cold start',
      (r) => r.coldStartMs,
      (ms) => `${ms.toFixed(1)} ms`,
    );
    for (const op of Object.keys(bare.ops ?? {})) {
      row(op, (r) => r.ops?.[op], fmtNs);
    }
    row('rss', (r) => r.rss, fmtMb);
    row('heap used', (r) => r.heapUsed, fmtMb);
    for (const [name, result] of Object.entries(results)) {
      if (result.error !== undefined) {
        console.log(`\n${name} failed: ${result.error}`);
      }
    }
  }
} finally {
  rmSync(project, { recursive: true, force: true });
}

if (JSON_OUT !== undefined) {
  writeFileSync(JSON_OUT, `${JSON.stringify(report, null, 2)}\n`);
  console.log(`\nwrote ${JSON_OUT}`);
}
