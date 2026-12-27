#!/usr/bin/env node
// What do popular npm packages do when they are installed and imported?
//
//   node scripts/survey-packages.mjs <list.txt> <out.json>
//
// Runs `dephawk x <package> --json` for every name in the list (one a line,
// `#` starts a comment) and writes what each one did. This EXECUTES every
// package on the list — its install scripts and its top-level code — so:
//
//   - HOME is an empty scratch directory, and the environment is rebuilt from
//     nothing but PATH and TMPDIR: there is no token, key or settings file of
//     yours for a package to find through either;
//   - npm only resolves versions at least seven days old (`min-release-age`),
//     so a release published an hour ago by whoever stole a maintainer's
//     token is not the one that runs;
//   - the list should be packages with years of history. This is a survey of
//     what ordinary packages do, not a way to look at a suspicious one — that
//     is `dephawk feed`, which hides the home directory at the kernel.
//
// Nothing is blocked (observe mode): the point is what they do when let.
import { spawnSync } from 'node:child_process';
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const [listPath, outPath] = process.argv.slice(2);
if (listPath === undefined || outPath === undefined) {
  process.stderr.write('usage: node scripts/survey-packages.mjs <list.txt> <out.json>\n');
  process.exit(2);
}

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const cli = join(root, 'dist', 'cli.js');
const { version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const names = readFileSync(listPath, 'utf8')
  .split('\n')
  .map((line) => line.replace(/#.*/, '').trim())
  .filter((line) => line.length > 0);

const scratch = mkdtempSync(join(tmpdir(), 'dephawk-survey-'));
const home = join(scratch, 'home');
mkdirSync(home, { recursive: true });
const env = {
  PATH: process.env.PATH ?? '',
  TMPDIR: process.env.TMPDIR ?? tmpdir(),
  HOME: home,
  NO_COLOR: '1',
  npm_config_cache: join(scratch, 'npm-cache'),
  npm_config_min_release_age: '7',
  npm_config_update_notifier: 'false',
  npm_config_fund: 'false',
  npm_config_audit: 'false',
};

/** The temp directory as the runtime names it, and as it really is (macOS: `/private/var/…`). */
const temps = [...new Set([env.TMPDIR, realpathSync(env.TMPDIR)])].map((path) =>
  path.replace(/\/+$/, ''),
);

/** Scratch paths out of a detail, so two runs of the survey can be compared. */
const tidy = (text) => {
  let tidied = text
    .replace(/\S*\/dephawk-x-[A-Za-z0-9]+\//g, '<sandbox>/')
    .split(home)
    .join('~')
    .split(scratch)
    .join('<scratch>');
  for (const temp of temps) {
    tidied = tidied.split(temp).join('<tmp>');
  }
  // A download URL's query is a signature good for an hour: nothing to keep,
  // and different on every run.
  return tidied.replace(/^(https?:\/\/[^?\s]+)\?\S*$/, '$1?…');
};

const results = [];
const started = Date.now();
for (const [index, name] of names.entries()) {
  const began = Date.now();
  const child = spawnSync(process.execPath, [cli, 'x', name, '--json'], {
    env,
    cwd: scratch,
    encoding: 'utf8',
    timeout: 300_000,
    maxBuffer: 64 * 1024 * 1024,
  });
  const seconds = Math.round((Date.now() - began) / 100) / 10;
  let report = null;
  try {
    report = JSON.parse(child.stdout.slice(child.stdout.indexOf('{')));
  } catch {
    // Left null: the entry says the run produced no report.
  }
  const entry =
    report === null
      ? { package: name, failed: true, seconds, note: tidy(child.stderr.slice(-400)) }
      : {
          package: name,
          seconds,
          techniques: report.recognisedTechniques ?? [],
          exfiltration: (report.likelyCredentialExfiltration ?? []).length,
          findings: (report.findings ?? []).map((finding) => ({
            package: finding.package,
            capability: finding.capability,
            detail: tidy(String(finding.detail)),
            ...(finding.technique ? { technique: finding.technique } : {}),
          })),
        };
  results.push(entry);
  process.stderr.write(
    `[${String(index + 1)}/${String(names.length)}] ${name}: ${
      entry.failed ? 'no report' : `${String(entry.findings.length)} findings`
    } (${String(seconds)}s)\n`,
  );
  // Written as it goes: a survey that dies at package 90 still has 89.
  writeFileSync(
    outPath,
    `${JSON.stringify(
      {
        date: new Date(started).toISOString().slice(0, 10),
        dephawk: version,
        node: process.version,
        platform: `${process.platform}-${process.arch}`,
        minReleaseAgeDays: 7,
        packages: results,
      },
      null,
      2,
    )}\n`,
  );
}

rmSync(scratch, { recursive: true, force: true });
