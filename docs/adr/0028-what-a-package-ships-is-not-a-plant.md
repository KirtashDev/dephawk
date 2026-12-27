# 28. What a package ships is not a plant, and what npm does is not the package

- Status: accepted
- Date: 2026-12-27
- Changes: the "matched anywhere in the tree" rule for CI pipeline definitions
  in the attack-recognition layer
- Builds on: [0019](0019-the-installers-own-work-set-apart.md),
  [0020](0020-what-the-installer-may-do.md)

## Context

dephawk was run on 131 popular packages, each installed and imported
([what they did](../what-popular-packages-do.md)). Four things in its own
report were wrong, and none had shown in a fixture, because the fixtures are
packages written to attack and these are packages written to work.

**An install was refused.** Old packages ship their `.travis.yml`; newer ones
ship `.github/workflows/`. There were 23 such files in a tree of 213 packages,
and 8 in this repository's own `node_modules`. A write of a CI pipeline
definition was named `ci-workflow-persistence` wherever in the tree it was —
"the attack is the write itself" — and a named technique is never granted to
the package manager (ADR 0020). So npm unpacking `node_modules/pump/.travis.yml`
was the Shai-Hulud worm, and `dephawk guard --enforce npm install pump` did
not install pump. In observe mode the same install listed the technique once
per file.

**npm's work was reported as the package's.** `dephawk x <package>` leaves
out what npm does to install it, and knew npm's libraries by a list of names.
npm 11 ships `undici`, which is not on the list and compiles WebAssembly.
`dephawk x fsevents` — no dependencies — reported it, as did five others.

**A socket file was the network.** "Read a secret, then reached the network"
counted any connection. `pm2` reads variables named like secrets and connects
to `~/.pm2/interactor.sock`, its own daemon.

**The summary an agent reads left out the network.** `x --json` and the MCP
tools listed a call when it was `sensitive`. The report in words lists it
when it is sensitive _or granted by no policy_, which is what a connection is
under `x`.

## Decision

1. **The package manager may unpack a CI file a package ships.** Unpacking
   already had one exception to "a named technique is never the installer's
   work": every package has a `package.json`, which is `manifest-tamper` to
   the letter. `ci-workflow-persistence` is the second, on the same terms —
   a file under a project's `node_modules` or the installer's own store,
   written by the installer's own code, and, where that grants anything, in
   the installer's own process.

   The rule itself is unchanged. A dependency that writes a pipeline
   definition is named for it wherever it writes it, its own directory under
   `node_modules` included: a lifecycle script has no business unpacking
   anything.

2. **A write under `node_modules` is judged by where it lands as well.** The
   file interceptor followed links only for a path that looked mundane, and a
   path under `node_modules` never does. With (1) that would be a way to have
   npm plant the project's pipeline: a link at `node_modules/way-out` to the
   root of the project, and `node_modules/way-out/.travis.yml` is a path the
   installer may write. Such a write is now resolved, and when the real target
   is one the rules name — a pipeline, a hook, a protected path, a credential
   file — that target is what is reported and judged.

3. **In `x`, what only npm's code did during the install is left out by
   place.** Every frame in the directory npm was run from, or the runtime's:
   the test `guard` uses (ADR 0019). One frame from anywhere else and the row
   stays; a call that was blocked always stays. The list of names is kept for
   when where npm lives cannot be told.

4. **A socket file or a named pipe on this machine is not the second half of
   an exfiltration.** The connection is still a row. A container runtime's
   control socket still counts: talking to it is a way out.

5. **`x --json` and the MCP summaries list what the report in words lists**,
   and the MCP tool that runs a command sets the package manager's own work
   apart as `guard` does, saying how many calls that was. Asked about
   `npm install pump`, an agent had been told that four packages touched
   something sensitive across 56 calls and that two attack techniques were
   recognised. Every one was npm.

## Consequences

- `guard --enforce npm install` installs packages that ship CI files. Checked
  with `pump` and `simple-get` from the registry and with a clean install of
  this repository's own lockfile (177 packages, 8 such files), which the
  published 0.19.1 refuses; and by a fixture in
  `test/e2e/guard-installer.e2e.test.ts`.
- The installer led through a link to the project's root is refused, and the
  finding named. The same test fails with (1) and without (2).
- One more `realpath` for each write into a package's directory — every file
  an install unpacks. About 14 µs each.
- **What (1) gives up.** Stack-and-place trust for one more kind of write. In
  enforce mode the allowance is asked only in the package manager's own
  process (ADR 0020), which a lifecycle script is not. In a report, a script
  that could make npm's own code write a CI file under `node_modules` with no
  frame of its own on the stack would have that write counted with npm's. It
  would also have written a file that nothing runs.
- **What (3) gives up.** The same, for `x`: it decides what a report lists,
  never what is allowed — under `x --enforce` the call is judged as before.
- The other persistence rules (editor hooks, git hooks, service units) are
  unchanged: none matched a file in either tree, so there was nothing to fix
  and no reason to widen a pass.
- No red-team case was added. For a dependency nothing changed, so there is no
  new attempt to make from inside one; the attempt the change invites is the
  installer's, and it is the e2e test above.
