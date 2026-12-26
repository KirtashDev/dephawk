# 20. What the installer may do, by being the installer

- Status: accepted
- Date: 2026-12-23
- Builds on: [0014](0014-whose-permission-a-call-needs.md),
  [0019](0019-the-installers-own-work-set-apart.md)

## Context

[0019](0019-the-installers-own-work-set-apart.md) took the package manager's
own calls out of the report, and in doing so made one thing plain that had
been under the noise: **with no policy written,
`dephawk guard --enforce npm install` did not install anything.** Enforce mode refuses, to every package,
what the policy grants to none — and npm's own libraries are packages like any
other to the engine. npm was stopped at its first read of `.npmrc`, or of
`NPM_TOKEN`, and exited.

The way out was to write a policy that grants `@npmcli/config`, `graceful-fs`,
`@npmcli/promise-spawn` and the rest what an install needs, or to have
`dephawk init npm ci` draft one. That is a policy about npm's internals, which
change with npm, written by somebody who wanted to block a `postinstall`.

The obvious fix — a built-in grant for those package names — is the confused
deputy [0014](0014-whose-permission-a-call-needs.md) is about, built in: a
lifecycle script loads npm's own `promise-spawn` from where npm is installed
and has it start a process. And a name is what a package gives itself.

## Decision

**In `guard`, the package manager may do what an install consists of, because
it is the package manager — and three things have to be true of a call for it
to count as the package manager's.**

1. **The process is the package manager's.** `guard` resolves the command it
   is about to run (`npm`, `npx`, `pnpm`, `yarn`) to the directory that
   package manager really lives in, before anything runs, and puts it in the
   policy the process tree is handed (`Policy.installer` — dropped from any
   config file, kept only from `DEPHAWK_POLICY`, which every child is pinned
   to). Each monitored process asks once at startup whether its own main
   script, followed through links, is inside that directory. Only then is
   anything in it ever judged as the installer's. A lifecycle script is
   another process, with a main script in the project: **nothing it does is
   the installer's, whatever it loads and whatever its stack looks like.**
2. **The whole stack is the package manager's.** Every frame — all of them,
   not the twelve kept for display — is in that directory or is the runtime's,
   at least one is in it, and so is the stack the call was scheduled from when
   there is one (`Attribution.installer`, three-valued). This is for code that
   gets itself loaded into the package manager's process: a `.pnpmfile.cjs`
   and what it requires, a preload.
3. **The call is install work** (`installerMay`): its environment; `.npmrc`
   and its own files; a registry configured before the install started;
   files under the project's `node_modules` and in its own cache; a process
   started; a native addon out of its own directory, and the `util` binding;
   its own credentials sent to one of those registries.

A call that passes all three is allowed, before the per-package rules are
looked at. Everyone on that stack is the installer, so `authority: 'chain'`
has nobody to ask. Anything else the package manager does — a credential file,
any other host, a write elsewhere, `npm publish`, a detached process, a raw
`fs` binding, `vm` — is judged by the policy as before, and refused by the
default. dephawk's own files stay refused to everyone.

`--strict-installer` leaves the profile out of the policy: the package manager
is judged by the policy alone, as before this change.

The same holds under `dephawk run` when the command is a package manager
(`npm test`): before this, `run --enforce npm test` stopped npm before a test
had run.

Two things the first release of this got wrong, both found by running it with
a real token in a real `~/.npmrc`:

- **A call with nobody on the live stack.** npm's request leaves from a
  stream's internals; the call is attributed from the stacks of whoever wrote
  to that socket. Test 2 now reads those too: the call is the installer's only
  if every writer is, and the live stack has nobody else's frame.
- **A registry on loopback** (`registry=http://localhost:4873/`) was not among
  the registries. It is, when the configuration read before the install names
  it.

## Consequences

- `dephawk guard --enforce npm install`, `npm ci`, `npm install <pkg>`,
  `npx <pkg>` and `pnpm install` complete with no policy, and a lifecycle
  script's theft is blocked in its own process. Run against the real npm 11
  and pnpm 10. yarn is recognised and has not been run: it is not on the
  machine this was built on.
- A `guard` policy no longer needs to name npm's internals. One that does is
  unaffected: the grant only ever adds.
- **A lifecycle script is started.** Starting processes is granted to the
  installer because an install with scripts cannot finish without it, and
  current npm runs none it was not told to. What a JavaScript script then does
  is enforced in its own process. What a script that is _not_ JavaScript does
  (`curl … | sh`) was never visible to this layer, with or without this
  change; `--sandbox` is the layer that holds it
  ([0016](0016-an-os-sandbox-set-from-the-policy.md)).
- **What rests on what.** The first test rests on `DEPHAWK_POLICY` reaching
  every process unaltered, which is what the spawn interceptors pin, and on
  the main script of a process not being the installer's unless the process
  is. Something outside JavaScript can start
  `node --require evil.js …/npm-cli.js`; then test 2 is what is left, and it
  is by stack. Whatever started that process could have done anything a shell
  can already.
- Verified by removing test 1 and watching two end-to-end cases fail: a script
  handing the installer's own spawn to a timer, and one handing it the read of
  `NPM_TOKEN`.

## Alternatives considered

- **Grants by package name** for npm's internals. See Context.
- **By stack alone.** A script in its own process hands the installer's
  library to `setTimeout`; no frame of the script is on the stack when it
  runs. This is the case the process test exists for.
- **Explicit rules win** — skip the grant for any package the policy names.
  `graceful-fs` and `semver` are in npm and in many projects; a rule written
  for the project's copy would have stopped npm's. The grant always applies,
  and `--strict-installer` is the way to have none.
- **Refuse the installer its child processes.** Safer on paper: no lifecycle
  script runs at all. It breaks every install that builds something, and npm
  already runs only the scripts it was told to.
