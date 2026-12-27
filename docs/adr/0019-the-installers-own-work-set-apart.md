# 19. The installer's own work, set apart

- Status: accepted
- Date: 2026-12-23
- Builds on: [0005](0005-protecting-the-guard-audit-log.md),
  [0018](0018-a-feed-made-from-behaviour.md)

## Context

`dephawk guard npm install` watches the package manager as well as the
lifecycle scripts it starts, and it should: the scripts are started from that
process. But npm, to be npm, reads every environment variable, reads `.npmrc`,
talks to the registry, and writes a `package.json` for each package it
unpacks. Measured on an install of two packages, one with a `postinstall` that
steals: **nineteen calls** in the report were npm's own, each marked sensitive,
one of them carrying _known attack technique — how ChainDrop propagated_, and
a _likely credential exfiltration_ line naming `@npmcli/agent` and
`registry.npmjs.org`. The dependency's seven rows were under them.

A report that says the same alarming thing on every run is one nobody reads.
It also made the gates useless for an install: `guard --fail-on sensitive` and
`--fail-on violation` failed on every machine, by npm reading its settings.

`dephawk feed` had met the same thing and dropped the package manager's calls
by their stack ([0018](0018-a-feed-made-from-behaviour.md)). That is right
there, where the run is a detonation in a sandbox with nothing to take. It is
not enough here, on a real machine, for two reasons a test now pins down: a
stack is twelve frames deep and is a list of strings, and a lifecycle script
can load the package manager's own libraries and have them act for it.

## Decision

**In `guard`, what the package manager does to be a package manager is counted
in one line instead of listed** — and a call has to pass two tests to be
counted there, neither resting on the other.

1. **It is the installer's code, by place.** Before anything runs, the CLI
   resolves the command it was given (`npm`, `npx`, `pnpm`, `yarn`) to the file
   on `PATH`, follows it to the package it belongs to, and takes that
   directory. A call is the installer's when every frame of its stack is in
   that directory or is the runtime's, and at least one is in that directory.
   Not by name: a tarball can bundle a `node_modules/graceful-fs`, and a
   project can depend on something called `npm`. A package manager found
   _inside the project being installed_ is not taken as one at all.
2. **It is install work.** Reading the environment; reading `.npmrc` or the
   installer's own files; connecting to a registry this install was configured
   with _before it started_; writing a file under the project's
   `node_modules`. Nothing else: not a process started, not a credential file,
   not a host that is not a registry, not a write anywhere else, not a named
   technique (`manifest-tamper` under `node_modules` excepted — unpacking is
   that pattern exactly), and never a call that was actually blocked.

What passes both is left out of the console report, the SARIF file and the
`--fail-on` decision, and is said in a line under the report:

```
dephawk: npm itself — 19 calls set apart from the report: its environment (5), its settings (3), its registry (4), the files it unpacked (7).
           17 are outside your policy: enforce mode would stop npm there, so grant it first.
           --show-installer lists them; the HTML report has every call.
```

`--show-installer` puts them back. The HTML report, `--record` and `init`
always have every call. _(`init` no longer drafts them, since
[0027](0027-a-draft-is-for-the-run-that-will-enforce-it.md):
`--strict-installer` does.)_ `dephawk run` is unchanged, and so is any `guard`
whose command is not one of those four — `sh -c "npm ci"`, a `make` target,
Bun (which is not JavaScript and records nothing of its own).

## Later: `run`, when the command is a package manager

`dephawk run npm test` had the same report: npm's own rows above whatever the
tests' dependencies did. The same two tests now apply under `run` whenever the
command resolves to a package manager, with one addition that `guard` does not
have — the package manager starting **one of the project's own scripts, word
for word** (`sh -c <script>`, as `package.json` had them before the run, with
any arguments passed on after it) is set apart too. Under `run` that spawn is
the thing that was asked for; under `guard` every script an install starts is
worth a row, so `guard` is given no list of scripts.

### Later still: its credentials, to its registry

The first version listed every `data.egress` row, whoever sent it. With a
token in `~/.npmrc` that is a row on every install — npm sending the token to
the registry the token is for. It is set apart now, counted with "its
registry", under the same two tests and only when the destination is a
registry configured before the install. To any other host it is a row.

## Consequences

- The same install reports **seven rows, all the dependency's, plus the row
  where its script was started**. That one stays —
  `@npmcli/promise-spawn → spawn sh -c node setup.js` — because starting a
  lifecycle script is the one thing the installer does that is worth reading.
- `guard --fail-on sensitive|violation` can gate an install: it fails on what a
  dependency did, not on npm reading `.npmrc`.
- The line says how many of the installer's calls the policy refuses. That is
  a fact people could not see before under the noise: **with no policy,
  `guard --enforce npm install` stops npm at its own first read.** Enforce mode
  for an install needs a policy that grants the package manager;
  `dephawk init npm ci` drafts it. This change does not alter enforcement;
  [0020](0020-what-the-installer-may-do.md) does.
- **A declared limit.** `vm.runInThisContext(code, { filename: 'node:fs' })`
  gives a script the runtime's name, so a lifecycle script that loads the
  installer's own libraries and calls them from such a frame passes test 1.
  It then has only test 2 to hide behind: it can have its environment reads,
  an `.npmrc` read, a request to the registry or a write under `node_modules`
  counted as npm's. It cannot have a credential file, another host, a spawned
  process, a workflow or a `vm` call counted as npm's — and the `vm` call that
  made the disguise is itself on the page. The write under `node_modules` is
  the one that matters (it is how ChainDrop spread); before this change the
  same write was reported as `graceful-fs`, on every install, beside four
  identical rows that were npm unpacking.

## Alternatives considered

- **A list of the package manager's package names** (`@npmcli/*`, `pacote`,
  `graceful-fs`, …), as `dephawk x` has. A name is what a package gives
  itself; a dependency that bundles `graceful-fs` would have its writes set
  apart.
- **By stack alone**, as `feed` does. See Context: not on a real machine.
- **By process** — the installer's is the process `guard` started. It is the
  stronger test and it is not available yet: events carry no process, the
  sandbox and Windows put other processes in between, and a preload reaches
  into that process anyway. Worth doing with the next change to the sink's
  format.
- **Granting the installer in the policy engine**, so that enforce mode works
  with no policy. That changes what is _allowed_, by a rule the watched code
  can reach for, and wants `authority: 'chain'`
  ([0014](0014-whose-permission-a-call-needs.md)) thought through for it. Not
  in a change about a report — it is [0020](0020-what-the-installer-may-do.md).
