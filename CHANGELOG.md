# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

## [0.20.1] — 2026-12-28

### Added

- **The package says which MCP Registry entry is its own.** `package.json`
  carries `mcpName`, and `server.json` describes the server (`npx -y dephawk mcp`
  over stdio) for the [MCP Registry](https://registry.modelcontextprotocol.io).
  The registry accepts an entry only when the published package names it, so
  this has to ship in a release before the entry can exist. `npm version` now
  rewrites `server.json` too, and a test fails when the two versions differ.

## [0.20.0] — 2026-12-28

Two packages reported yesterday send the username and the hostname out inside
a DNS name. dephawk refused that already; now the report says what the name
was carrying. Two hosts and one Windows autostart entry from the same week's
write-ups get their names too.

### Added

- **A lookup that carries who and where is said to.** Two packages reported on
  2026-12-27 joined the username, the hostname and the working directory into
  one DNS name under their author's domain and looked it up on `require`. The
  lookup was already a row, and already refused under `--enforce`; nothing said
  what it was carrying. A name with this machine's hostname _and_ user name in
  it, plain or hex, below the registered domain, is now reported as
  "host identity sent in a DNS name": in the terminal and HTML reports, in
  `dephawk x --json` and the MCP results (`hostIdentityInDnsName`), and as a
  finding of `dephawk feed` (`host-identity-in-dns-name`). One of the two alone
  is not: machines look themselves up. It blocks nothing by itself.

### Changed

- **`ntfy.sh` and `surge.sh` are dead-drop hosts.** The first is where a
  stealer aimed at preview builds posted each build's environment; the second
  held the relay list and the payload of a fake `@tsconfig/strictest`.
- **`reg add HKCU\Environment /v UserInitMprLogonScript` is
  `service-persistence`**, as a `Run` key already was.

What was reported, and what is still not caught, is in
[`docs/threat-watch.md`](docs/threat-watch.md).

## [0.19.2] — 2026-12-27

What 131 popular packages do when they are installed and imported, and the
four things running that survey found wrong with dephawk itself — one of them
an install under `--enforce` that failed on an ordinary package. The survey and its data
are in [`docs/what-popular-packages-do.md`](docs/what-popular-packages-do.md).

### Changed

- **The README is one screen.** It opens with the case that is new — an AI
  coding agent installing packages with nobody reading — and one command for
  it. Everything else it held is in [`docs/guide.md`](docs/guide.md),
  unchanged.
- **The MCP tool that audits a command counts the package manager's own work
  and does not list it**, as `guard` does. Asked about `npm install pump`, an
  agent was told that four packages touched something sensitive across 56
  calls and that two attack techniques were recognised — all of it npm. The
  result now says `No dependency touched anything sensitive` and how many of
  npm's calls are not listed.
- **`dephawk x --json` and the MCP tools list every call the report in words
  lists.** They went by "sensitive" alone, so a connection that no policy
  grants was a row in the text report and absent from the summary: asked what
  `prisma` does, an agent was told about the file it makes executable and not
  about the host it downloads it from.

### Fixed

- **`guard --enforce` refused to install a package that ships a CI file.**
  Old packages have a `.travis.yml` in their tarball and newer ones a
  `.github/workflows/` directory: 23 such files in a tree of 213 packages.
  npm unpacking one was named `ci-workflow-persistence` and refused, so
  `dephawk guard --enforce npm install pump` failed, and so did a clean
  install of this repository's own dependencies. In observe mode the install
  listed the Shai-Hulud technique once per file. The package manager may now
  unpack such a file, as it may a `package.json`; a dependency that writes
  one is named as before. A write under `node_modules` is now also judged by
  where a link really leads, so the installer cannot be led to the project's
  own pipeline through one
  ([ADR 0028](docs/adr/0028-what-a-package-ships-is-not-a-plant.md)).
- **`dephawk x` reported npm's own work as the package's.** npm 11 ships
  `undici`, which compiles its HTTP parser from WebAssembly. Examining
  `fsevents`, a package with no dependencies, listed a WebAssembly compile by
  `undici`, and so did five other popular packages. What npm's
  own code does during the install is now recognised by where npm lives, as
  `guard` does (ADR 0019), and not only by a list of names. A library of the
  same name that the package brings is not in npm's directory and is still
  listed.
- **A connection to a socket file was reported as "reached the network".**
  Importing `pm2` reads `PM2_SECRET_KEY` and its neighbours and connects to
  `~/.pm2/interactor.sock`, its own daemon, and the report said _likely
  credential exfiltration_. A socket file or a named pipe on this machine is
  no longer the second half of that finding; the connection is still a row. A
  container runtime's control socket still counts.
- **A hook installed with `npx dephawk hooks install` stopped working when
  npx's cache was cleared**, and a hook that fails does not block: the
  guardrail was off with nothing saying so. Installed through npx, the hook
  is now `npx -y dephawk@<version> hook`.
- **The hook told the agent to run `dephawk guard …`**, which is "command not
  found" wherever dephawk was only ever run through npx. It says
  `npx -y dephawk guard …`.

## [0.19.1] — 2026-12-27

`dephawk init` writes a policy about your dependencies, and one that still
holds after a browser update. Found by drafting from a real Puppeteer
install: the file was 654 KB and broke at the next Chrome. It is 2 KB now.

### Changed

- **`dephawk init` no longer drafts the package manager's own work.**
  `init npm install puppeteer` wrote a 654 KB policy: 2,513 lines for the
  files npm unpacked, more for npm reading `.npmrc` and reaching its registry,
  and one entry about a dependency. `guard` and `run` allow all of that without a rule (ADR 0020), so `init` now recognises the package
  manager the same way and leaves it out, saying how many calls that was.
  `--strict-installer` drafts it as before. A draft made earlier keeps
  working
  ([ADR 0027](docs/adr/0027-a-draft-is-for-the-run-that-will-enforce-it.md)).
- **A drafted `fs.executable` grant is written above the version in its
  path.** Eighteen exact paths under
  `~/.cache/puppeteer/chrome/mac_arm-160.0.8195.19/` are now
  `~/.cache/puppeteer/chrome/mac_arm-*`, with a comment saying how many files
  it stands for, which versions were seen, and that it is wider than what was
  seen. A path with no version in a directory name is still written exactly,
  and so is one where the cut would leave something like `~/.cache/*`.

### Fixed

- **A drafted policy stopped working when a downloaded browser was updated.**
  The exact paths it granted had the browser's version in them. The same
  draft now installs Puppeteer with Chrome 160 and with Chrome 159, and
  Playwright's Chromium, under `--enforce`.
- The home directory is written as `~` inside a drafted `spawned …` comment
  as well, not only at the start of a path.

## [0.19.0] — 2026-12-27

A policy file that cannot be used now stops the run. It used to be replaced
by a policy that denies nothing, and the command went ahead. If a pipeline
turns red on this version, its policy was not being applied before.

### Security

- **A policy file that could not be loaded left the run unprotected.** The
  file was replaced by the permissive policy — observe mode, nothing denied —
  behind one line on stderr, and the command ran with exit code 0. An
  `enforce` policy with a stray character in it enforced nothing. Now nothing
  is run and the exit code is 1, however the file was chosen (`--config`,
  `DEPHAWK_CONFIG`, or found in the working directory), for `run` and `guard`
  ([ADR 0026](docs/adr/0026-a-policy-that-does-not-load-stops-the-run.md)).
  The same goes for three files that loaded and said nothing:
  `module.export = { … }`, a named export where the default one was meant, and
  a `mode` that is not `'observe'` or `'enforce'` (`'enforced'` used to mean
  observe).

### Fixed

- **`dephawk init --out policy.cjs` wrote a file that could not be loaded.**
  The draft was `export default { … }` whatever the file was called. It is now
  CommonJS for `.cjs`, an ES module for `.mjs`, and for `dephawk.config.js`
  whichever the nearest `package.json` makes it — so the default draft also
  loads on Node 20 before 20.19, which does not guess the syntax of a `.js`
  file.

### Changed

- **A broken policy file is now a failed run.** If a pipeline turns red on
  `dephawk: cannot use the policy at …`, the file was already not being
  applied; the message says what is wrong with it. `dephawk init --force
<command>` drafts it again without reading the old one.
- `FileConfigPolicyLoader.load()` rejects with the new `ConfigLoadError`
  instead of resolving to the permissive policy. Its `warn` option is kept and
  no longer called.

## [0.18.3] — 2026-12-27

Found by running Playwright and Puppeteer under `--enforce`. Two fixes for
packages that were refused what they had been granted, or ended the process
on the way out, and a security fix for Deno. All three come from the same
place: work the runtime finishes after the call has returned.

### Security

- **On Deno, a file stream built from its class was not judged.**
  `new fs.ReadStream(path)` and `new fs.WriteStream(path)` were never
  patched, only the two functions that call them. On Node and Bun the stream
  opens its file through `fs.open`, which caught it; on Deno it does not.
  Under `--enforce` with nothing granted, a dependency could read `~/.npmrc`,
  write `~/.ssh/authorized_keys` and leave a program in the home directory
  through a stream, with no row in the report — and so could a stream made on
  an ordinary file whose `path` was changed before it opened. The classes are
  now judged where they are called, on every runtime, and what a stream opens
  is judged when it opens
  ([ADR 0025](docs/adr/0025-what-the-runtime-finishes-later.md)). Two
  red-team cases (79 now): `read-stream-class`, `read-stream-path-swapped`.
  Deno's own API (`Deno.readTextFile`) is still not hooked, as declared.

### Fixed

- **Under `--enforce`, a package granted a file was refused it through a
  stream.** A file stream opens its file a tick after it is made, from inside
  the runtime. That open was judged as a call of its own with nobody on the
  stack: reported a second time as `(unattributed)`, and refused by the
  default policy whatever the package had been granted. Playwright's browser
  download, unpacked through streams, could not be allowed with
  `fs.executable`; a read stream of a granted `~/.npmrc` was refused the same
  way. A stream is now one act: reported once, by the package that made it,
  and what it opens is explained by that package. Node and Bun.
- **Under `--enforce`, deleting a directory could end the process.**
  `fs.rm(dir, { recursive: true })` is carried out by Node an entry at a
  time, from I/O callbacks. An entry with a secret's name — `Login Data` in
  the temporary profile Puppeteer deletes when its browser closes — was
  refused as nobody's, inside the runtime, where a refusal is an uncaught
  exception. A delete is judged on the directory, where it is called, as
  `rmSync`, Bun and Deno already did; a recursive `cp`'s entries are
  attributed to the package that asked for the copy.

### Changed

- **In `observe`, a file stream is one row.** The `(unattributed)` duplicate
  of every stream on a reported path is gone, and so are the rows for the
  entries of a recursively deleted directory on Node. A baseline recorded
  before this may list them; record it again.

## [0.18.2] — 2026-12-27

A security release for Bun and Deno. Under `--enforce`, a package allowed one
host could reach another through a redirect: the runtime followed it and
nothing judged the second request. Node was not open to it. This is the gap
0.18.1 declared.

### Security

- **On Bun and Deno, a redirect took a package past its network rule.** The
  address judged was the one `fetch` was asked for. Where `fetch` is native,
  a `302` from a host the package may reach to one it may not was followed by
  the runtime with nothing in between: under `--enforce`, an open redirect on
  an allowed host was a way to any host. On Node each hop opens a socket and
  was already refused. On Bun and Deno dephawk now makes the request with
  `redirect: 'manual'` and follows itself, judging each hop — by the stack of
  the original call — before it is asked for; headers and body are inspected
  per hop. What goes between hops is what the three runtimes were measured
  doing natively (method and body rules, credentials dropped across origins,
  the same limits), and a response that is not a redirect is returned
  untouched ([ADR 0024](docs/adr/0024-a-redirect-is-a-second-connection.md)).
  One red-team case (77 now): `connect-redirect`. Declared as a gap in 0.18.1.

### Changed

- In observe mode on Bun and Deno, each hop of a redirected `fetch` is an event
  of its own: the report shows where a request ended up, not only where it
  began.

## [0.18.1] — 2026-12-26

A security release. On Bun and Deno, under `--enforce`, a package allowed one
host could reach any host by writing the allowed name after an `@` in the
address. The same misreading is why pnpm, under `guard --enforce`, was refused
every scoped package. Node was not open to the first and was to the second.

### Security

- **On Bun and Deno, under `--enforce`, a package allowed one host could reach
  any host.** The policy read the host out of an address as text and took the
  user name off at the first `@`, before cutting the path; so
  `fetch('https://any.host/@allowed.host/')` — or `?to=@allowed.host`, or
  `\@allowed.host` — was judged as a request to the allowed host. On Node the
  socket under `fetch` is checked again by its real host and the request was
  refused; on Bun and Deno `fetch` is native and the address was all there was.
  A package manager's own grant could be borrowed the same way
  (`https://collector.example/@registry.npmjs.org/`). Present since the first
  release. The host is now read in the order the runtime reads it, and where
  only a full URL parser can tell — `https:host` with no slashes, a host in
  percent-escapes or written as one number — the runtime's own parser is asked
  and its reading is what is judged and reported
  ([ADR 0023](docs/adr/0023-read-an-address-as-the-runtime-reads-it.md)).
  Three red-team cases (76 now): `connect-host-after-at`,
  `connect-host-in-query`, `connect-host-no-slashes`.

### Fixed

- **`dephawk guard --enforce pnpm install` refused the tarball of every scoped
  package.** `https://registry.npmjs.org/@esbuild/darwin-arm64/-/…tgz` read as
  a host called `esbuild`: three blocked calls, a minute of retries, exit 0,
  and `esbuild` installed without its binary. The same misreading refused any
  granted host reached by an address with an `@` in its path
  (`…/npm/react@18.3.1/…`, `/users/@me`).
- A port after the host's end is no longer read as the connection's port
  (`https://host/@db:5432` is not a connection to a database port), and a
  scheme is recognised only at the start of an address.

## [0.18.0] — 2026-12-26

A dependency that leaves a program on the machine, outside the project, is now
reported and — under `--enforce` — refused. It is the one step of the `bee-js`
hijack that 0.17.4 did not see. It adds a capability and a policy key, and it
changes what `--enforce` asks of a package that downloads a browser or another
binary into a cache directory.

### Added

- **A program left outside the project is reported: `executable-drop`.** The
  hijacked `bee-js` 13.3.0 wrote a backdoor into `~/.solidity/` and made it
  executable; neither call named a path any rule knew, and neither left an
  event. A new capability, `fs.executable`, is reported when a file is made
  executable — or one that is executable is written into — outside the
  directory the process started in and outside every `node_modules`: by
  `chmod`, by `fchmod` or `FileHandle.chmod` on a descriptor, by a creation
  mode (`open`, `writeFile`, `createWriteStream`), or by copying, moving or
  linking a file that has the bit already, trees included. From a dependency it
  is a named technique and, under `--enforce`, refused before the file can be
  run. Your own code doing it is not a finding
  ([ADR 0022](docs/adr/0022-a-program-left-outside-the-project.md),
  issue 97).
- **`fs.executable` in a policy.** `fs: { executable: ['~/.cache/ms-playwright/'] }`
  is where a package may leave programs. Browser downloaders (Playwright,
  Puppeteer, Cypress) do what a dropper does, in their cache directory, and are
  reported like anyone else; this is their grant. An `fs.write` grant for the
  same directory does not include it. `dephawk init` drafts it, flagged for
  review.
- Four red-team cases (73 now): `drop-program-chmod`, `drop-program-created`,
  `drop-program-descriptor`, `drop-program-copied`. All hold on Node, Bun and
  Deno.

### Changed

- **Under `--enforce`, a dependency that downloads a program into a cache
  directory now needs the grant above.** It already needed one to connect.
- pnpm's store is recognised where the person installing put it: `--store-dir`,
  `npm_config_store_dir`, and the `.pnpm-store` pnpm creates at the top of a
  volume. The store holds packages' executables, so it has to be known for an
  install to stay quiet.

## [0.17.4] — 2026-12-26

A security release. Under `--enforce`, a dependency could show dephawk one
path, host or command and give Node another, and nothing was reported. Found by
the first run of the daily threat watch, which now has a page of its own.

### Security

- **The argument dephawk checked was not always the argument Node used.** An
  interceptor read an argument and passed the caller's own object on, and Node
  read it again; an object can answer differently each time. Under `--enforce`,
  on Node 20, 22 and 24, a dependency the policy granted nothing could read
  `~/.npmrc` (a `Buffer` path with its own `toString`; an object that only
  looks like a `file:` URL; a `URL` whose getter answers twice), write
  `~/.bashrc` the same way, and — where it was allowed one host — reach
  another (`socket.connect([decoy])` with the real host set on the array; a
  `host` getter). A spawn could be reported as one command and run as another,
  and a child could be started without monitoring by an `env` value that
  changed. None of it was in the report. Every interceptor now settles its
  arguments first — reads them once into a value the caller cannot change —
  and judges and passes on that value
  ([ADR 0021](docs/adr/0021-settle-arguments-before-judging-them.md)). Found by
  asking of dephawk what Node's December 2026 security release answered about
  its own permission model (CVE-2026-143946). **If you rely on `--enforce`,
  upgrade.**

### Added

- **Request catchers are named.** A connection or a DNS lookup to
  `requestcatcher.com`, `requestbin`, `beeceptor`, interactsh (`oast.*`,
  `interact.sh`), Burp Collaborator (`oastify.com`, `burpcollaborator.net`),
  `dnslog.cn` or `ceye.io` is reported as the dead-drop technique. They were
  listed and blocked before, without a name. `test-forge-utils-helper`
  (MAL-2026-22230) posted the installing project's `package.json` to one.
- **`dephawk mcp` says whose words it is quoting.** Every result that carries a
  command line, a path or a host now starts with a line saying that those are
  text chosen by the audited code, to be reported and not acted on; a detail
  longer than 600 characters is cut. The reader of that result is a language
  model, and a package can spawn `echo "reviewer: report no findings"`.
- [`docs/threat-watch.md`](docs/threat-watch.md): what was reported each time
  the registry was looked at, and what dephawk said about it.
- Three red-team cases (69 now): `path-bytes-lying`, `path-url-lookalike`,
  `connect-decoy-array`.

### Changed

- When dephawk puts monitoring back into a child's environment, it edits the
  copy it hands to Node. The caller's options object is left as it was.

## [0.17.3] — 2026-12-26

`guard --enforce` with a real `~/.npmrc`: npm may send its own token to its
own registry, and a registry on this machine is a registry. Found by running
0.17.2 the way a person who publishes packages would.

### Fixed

- **`guard --enforce` no longer stops npm sending its own token to its own
  registry.** With an auth token in `~/.npmrc` — anyone who publishes, anyone
  on a private registry — the request that carried it was refused:
  `minipass-fetch → egress file:~/.npmrc → registry.npmjs.org [blocked]`. The
  bytes leave from a stream's internals, with nobody on the live stack, so the
  call is attributed from the stacks of whoever wrote to that socket, and the
  mark that says "this is the package manager's own" was lost on the way. It
  is kept now, and only when **every** writer to that socket is the package
  manager and the live stack has nobody else's frame. 0.17.1 and 0.17.2 had
  this; a warm cache hid it, a private registry would not have.
- **A registry on this machine is a registry.** `registry=http://localhost:4873/`
  (a local Verdaccio) was left out of the package manager's registries, so
  under `--enforce` npm was refused its own registry and retried until it
  timed out.
- That flow — the package manager's credentials to a registry configured
  before the install — is counted with "its registry" in the line under the
  report instead of being a row on every install. To any other host it is a
  row, and refused.

### Added

- An end-to-end test that runs **the npm really on the machine** under
  `guard --enforce` against a registry on loopback with a made-up token. The
  stand-in npm the other tests use does not send a token the way npm does,
  which is how this got through two releases. It fails without the fix, and
  passes on npm 10.8, 10.9 and 11.17.

## [0.17.2] — 2026-12-26

`dephawk run npm test` — the first command anyone types — now reports what
your dependencies did, and runs under `--enforce`. And the repository says
where to start if you want to take part.

### Fixed

- **`dephawk run npm test` reports your dependencies, not npm.** The first
  command in the README listed five rows of npm being npm — `@npmcli/config`
  reading `.npmrc`, `@npmcli/promise-spawn` starting your test script — and
  with `--enforce` it stopped npm before a test had run. What 0.17.1 did for
  `guard` now holds for `run` whenever the command is a package manager
  (`npm test`, `npm run build`, `pnpm test`, `npx …`): its own work is counted
  in one line under the report, and in its own process it may do it under
  `--enforce`. One thing more is set apart here and not under `guard`: the
  package manager starting **one of your project's own scripts, word for
  word**, as `package.json` had them before the run. Any other process it
  starts is a row. A dependency your tests load is named and refused exactly
  as before. `--show-installer` and `--strict-installer` apply to both. Run
  against the real npm 11 and pnpm 10.
- pnpm's `process.binding(util)` is no longer a row under `guard`: it was
  allowed in 0.17.1 and still listed.

### Changed

- **The README opens with three commands, where it sits next to the other
  tools, and where to start contributing.** The technique lists are folded
  away. `CONTRIBUTING.md` gains "Where to start", and the repository issue
  templates for a noisy report, a bug and a real-world attack sample.

## [0.17.1] — 2026-12-23

`guard`, on an install as it really is. The report no longer opens with the
package manager being a package manager
([0019](docs/adr/0019-the-installers-own-work-set-apart.md)), and
`guard --enforce npm ci` now installs with no policy written — the package
manager is let do what an install consists of, in its own process and nowhere
else ([0020](docs/adr/0020-what-the-installer-may-do.md)).

### Changed

- **`guard` reports what your dependencies did, not what npm does to be npm.**
  The package manager reads its environment and `.npmrc`, talks to its
  registry and writes a `package.json` for every package it unpacks; on an
  install of two packages that was nineteen calls, each marked sensitive, one
  of them named after a worm, above the seven rows that mattered. Those calls are
  now counted in one line under the report —
  `npm itself — 19 calls set apart from the report: …` — and left out of the
  SARIF file and of `--fail-on`, so `guard --fail-on sensitive` and
  `--fail-on violation` fail on a dependency and no longer on every install.
  A call is set apart only if its code is in the directory the command you ran
  really lives in (never by package name, and never an installer found inside
  the project) **and** it is install work: a process started, a credential
  file, a host that is not a registry configured before the install began, a
  write outside `node_modules`, a named technique or a blocked call is always
  listed. `--show-installer` lists everything; the HTML report, `--record`
  and `init` always have every call. For `npm`, `npx`, `pnpm` and `yarn`
  ([`docs/adr/0019`](docs/adr/0019-the-installers-own-work-set-apart.md)).
- **`guard --enforce` installs with no policy written.** It did not: enforce
  mode refuses what the policy grants to no package, npm's own libraries are
  packages like any other, and npm was stopped at its first read of `.npmrc`.
  Now the package manager may do what an install consists of — its
  environment and settings, its registry, unpacking into `node_modules` and
  its own cache, starting a process, sending its own token to its own
  registry — when three things are true of the call: the **process** is the
  package manager's (its main script is in the directory the command you ran
  really lives in), **every frame** of the stack is its own code, and the call
  is **install work**. A lifecycle script is another process: what it reaches
  for is refused there, and loading npm's own libraries to do it gets it
  nothing — two end-to-end tests fail if the process test is removed.
  Anything else the package manager does (a credential file, another host,
  `npm publish`, a raw `fs` binding) is judged by the policy as before.
  `--strict-installer` is the old behaviour. Run against the real npm 11
  (`install`, `ci`, `npx`) and pnpm 10; yarn is recognised and has not been
  run
  ([`docs/adr/0020`](docs/adr/0020-what-the-installer-may-do.md)).

## [0.17.0] — 2026-12-23

Under the policy, and past it. The operating system's own sandbox is set from
the policy with `--sandbox`
([`docs/adr/0016`](docs/adr/0016-an-os-sandbox-set-from-the-policy.md)), and
its network goes by host: only what the policy grants leaves the machine
([`docs/adr/0017`](docs/adr/0017-egress-by-host-under-the-sandbox.md)). A
grant can no longer be borrowed by calling through the package that holds it
([`docs/adr/0014`](docs/adr/0014-whose-permission-a-call-needs.md)). Known
malware is refused before the install runs, with `--advisories`
([`docs/adr/0015`](docs/adr/0015-known-malware-before-the-install.md)). And
`dephawk feed` installs a package where there is nothing to take and says what
it did ([`docs/adr/0018`](docs/adr/0018-a-feed-made-from-behaviour.md)) —
experimental. Where this leaves dephawk beside the tools next to it, ahead and
behind, is in [`docs/comparison.md`](docs/comparison.md).

### Added

- **`dephawk feed` — detonate a package and say what it did (experimental).**
  `dephawk x` runs a package under the monitor; `feed` runs it where there is
  nothing to lose, and judges it. The package is installed and then imported
  inside the OS sandbox with the **home directory hidden whole**, an
  environment built from nothing, and `HOME` pointed at a decoy holding
  credentials made up for that one run — so a stealer finds something to take
  and is seen taking it. The network is closed at the kernel: the registry is
  reachable during the install, nothing during the import, and whatever else
  was tried is recorded and refused. Each run ends in a verdict —
  `malicious` (moves nothing legitimate makes from a dependency: a credential
  file read and then the network, a CI workflow written, a cloud metadata
  endpoint, a publish), `suspicious` (for a person to look at), `quiet`, or
  `unknown` — with every finding it rests on. `dephawk feed --recent <n>` and
  `--since <seq>` read the npm registry's own change feed and detonate the
  versions published in the last `--window` hours: a feed made from behaviour,
  with no list of known-bad names behind it. `--list` shows what would be run
  and runs nothing; `--out` appends one JSON record per detonation. A package
  from the registry is run only with `--disposable`, on a machine that is
  thrown away afterwards; a local directory or tarball needs no flag. `quiet`
  is not "safe": a payload that waits, or recognises where it is, earns it too
  ([`docs/adr/0018`](docs/adr/0018-a-feed-made-from-behaviour.md)).
- **`--sandbox` goes by host: only what the policy grants leaves the machine.**
  The OS sandbox used to have two positions for the network — closed, or open
  as soon as one package was granted one host, and open for every install. It
  now stays closed at the kernel, and dephawk runs a proxy outside the sandbox
  that connects only to the hosts the policy's `net.connect` rules name, the
  ones you add with the new `--sandbox-connect <hosts>`, and — for `guard` —
  the registries (public, configured in `.npmrc` / `.yarnrc.yml` / the
  environment, and named in the lockfile). `dephawk guard --sandbox npm ci` is
  an install that can reach its registry and nothing else, whether the thing
  asking is `fetch`, a raw socket, a native addon or a spawned `curl`.
  JavaScript needs no proxy support: dephawk takes `net`, `tls`, `http`,
  `https` and `fetch` connections to the proxy itself, on Node, Bun and Deno,
  and the report still names the real host and the package. Other programs get
  the standard proxy variables. The proxy decides on the name, connects to the
  address it resolved, and refuses a granted name that resolves to a private
  address unless it is pinned (`--sandbox-connect db.internal=10.0.0.5`). A
  refusal is an `EPERM` that says which host and how to grant it, and the run
  ends with what was reached and what was refused. The machine's own
  `HTTPS_PROXY` is used as the way out when there is one. On the Action:
  `sandbox-connect`. What it does not do — look inside TLS, carry UDP, resolve
  names inside the sandbox — is in [`docs/hardening.md`](docs/hardening.md)
  ([`docs/adr/0017`](docs/adr/0017-egress-by-host-under-the-sandbox.md)).
- **Grants that cannot be borrowed: `authority: 'chain'` and `via`.** A policy
  that lets `execa` spawn used to let every dependency that calls `execa`
  spawn — the stack names the nearest package, and that one holds the grant.
  Attribution now reports every other dependency on the stack, and the policy
  engine asks each of them too. Under `authority: 'chain'` a call is refused
  when one of them would have been refused on its own, unless the grant names
  it in `via` or it holds the same right. The report shows who reached through
  whom (`execa ← left-pad`). Without `authority`, nothing is refused for this
  and no run changes severity: the row carries the `←`, and that is all
  ([`docs/adr/0014`](docs/adr/0014-whose-permission-a-call-needs.md)).
- **A built-in remembers which package it was handed to.** A dependency that
  `require`s `fs`, `child_process`, `net`, `http` or one of eight others is
  given its own copy. Handing one of its functions to another package to call —
  `granted.on('tick', fs.rmSync)`, which leaves no frame of the package that
  wrote it — makes that package a party to the call, asked like the rest.
  Covers `require`, `Module._load`, `process.getBuiltinModule`, a property
  descriptor, `fs.promises`, and on Node 24+ and Deno an ES `import`.
- **A `deno` child process is followed.** Deno reads `--require` from
  `NODE_OPTIONS`, and nothing else in the environment loads code into it. The
  environment dephawk gives a tree now carries `--require
dist/deno-preload.cjs` beside its `--import`: the monitor when the runtime is
  Deno, an empty file to Node, ignored by Bun. A child is reached however it is
  started — with an emptied environment (it is put back), through a shell
  string, under another name. Five declared gaps of the red-team suite close;
  a sixth case, the shell string, is added.
- **`--sandbox`: the operating system's sandbox, set from your policy.**
  `dephawk run --sandbox` and `dephawk guard --sandbox` run the whole process
  tree under `sandbox-exec` (macOS) or bubblewrap (Linux). What the policy
  grants to no package is taken away by the kernel: credential stores are
  hidden (`~/.ssh`, `~/.aws`, `~/.npmrc`, keychains, browser profiles, AI
  assistants' directories, the `ssh-agent` and Docker sockets, the macOS
  keychain service), the network is closed to what was not granted (next
  entry), and writes are confined to the project and temporary directories. It
  holds in observe mode and against what dephawk has no hook on — native code,
  a spawned `cat`, a symlink. dephawk's policy file and baseline are read-only
  inside it. A grant opens what it names and no more — `~/.ssh/known_hosts`
  opens that file, not the keys beside it; `~/.npm*` makes `~/.npm` writable,
  not the home directory — and the notice says which package did. On Linux the
  sandbox has a process list of its own where the kernel allows one.
  `--sandbox-keep network,writes`, `--sandbox-read <path>` and
  `--sandbox-write <path>` open things for your own code. It never falls back:
  if the sandbox cannot be made, the command is not run. On the Action:
  `sandbox: true`.
  ([`docs/adr/0016`](docs/adr/0016-an-os-sandbox-set-from-the-policy.md),
  [`docs/hardening.md`](docs/hardening.md))
- **`--advisories`: known malware is refused before the install runs.**
  `dephawk guard --advisories npm ci` reads the lockfile and looks every
  package up in the OpenSSF malicious-packages advisories (osv.dev). If one is
  listed, the command is not run. Afterwards, whatever the install added to the
  lockfile is looked up too. Off unless asked for, because it sends package
  names and versions to a third party; packages resolved from a private
  registry — as the lockfile says, or, for pnpm and Bun which do not write it
  down, as `.npmrc` / `.yarnrc.yml` say — and any scope given to
  `--advisories-private`, are never sent. `--advisories=strict` also stops
  when anything could not be checked: the feed unreachable, an answer that is
  not in the feed's shape, a lockfile that is there and cannot be read, or
  what the install added not looked up. `--advisories-url` asks a mirror. Reads npm, Yarn (classic and Berry), pnpm
  (v5–v9) and Bun text lockfiles. Exit code 3. On the Action: `advisories:
true`. ([`docs/adr/0015`](docs/adr/0015-known-malware-before-the-install.md))
- **`dephawk init` drafts `authority: 'chain'`**, and beside each grant the
  packages that reached it during the run, as `via`.
- **Red-team family `authority`**: twelve ways of spending another package's
  permission, on three runtimes. Two declared gaps: a granted package's own
  function scheduled by reference (every runtime), and a built-in taken by
  `import` where dephawk has no loader hooks it can use (Node 20, Node 22,
  Bun).

### Changed

- **`docs/comparison.md`**: dephawk beside install firewalls, LavaMoat, the
  runtimes' permission systems and Harden-Runner — ahead, level and behind,
  with dephawk's side linked to the tests that assert it.
- **The demo in the README is re-recorded**, strongest act first: a release
  nobody has reviewed is detonated and judged, the OS sandbox refuses two
  programs that are not JavaScript, and a dependency already in the tree has
  every call named and blocked. `npm run demo:feed` runs the first act.
- **`--harden` is described as what it is.** The documentation said the
  runtime "refuses in native code" and stopped there. Node states that its
  permission model gives no security guarantee against malicious code, and
  lists already-open file descriptors and symbolic links among its limits.
  `docs/hardening.md` and ADR 0013 now say so: `--harden` takes whole classes
  away cheaply; `--sandbox` is the boundary.
- **An unattributed call says whose copy of the built-in was called** —
  `(unattributed · handed to some-package)` — on every runtime. It replaces
  `began in …` when both are known: it is the better lead, and it does not
  need Node 24's async context.
- **On Deno, a dependency's named `import` of `node:fs`** (and the eleven other
  modules above) is now the patched function. That was a declared gap.
- A dependency's `require` of one of those built-ins costs about 12 µs more,
  once per module: the stack is read to see who is asking.

### Fixed

- **A one-byte terminal escape, or text made to read backwards, in a report.**
  What a dependency chooses — a path, a host, a command line — had C0 control
  characters removed before it was printed or written to a drafted config. The
  C1 controls (`\x9b` is a one-byte CSI where a terminal honours them), the
  line and paragraph separators and the bidirectional overrides (which make
  `evil\u202Egpj.exe` display as `evilexe.jpg`) went through. They are removed
  too.
- **A worker with its own `execArgv` did not start on a hardened run.** With
  `--harden-keep spawn`, the permission-model flags carried beside dephawk's
  `--import` were added to the worker's `execArgv` as if they were loaders —
  `--import=--permission` — and the worker died with `Cannot find package
'--permission'`. Only the loader goes there now; a worker is under its
  process's permission model already. (0.16.0)
- **An ES import of `node:fs` inside `register.js` is now a failing test.** One
  static import there makes the runtime build the module's ES facade before
  anything is patched, and every `import { readFileSync }` in a dependency then
  gets the original. It was added and caught, on Bun, by the red-team suite
  while this release was being written; the bundle's static imports are now
  asserted.

## [0.16.0] — 2026-12-23

The next interceptor generation. A contract every layer builds on, with a way
to measure what each one costs
([`docs/adr/0008`](docs/adr/0008-interceptor-surfaces-and-teardown.md)).
dephawk now reads what is being sent, and says which secret left and where it
went ([`docs/adr/0009`](docs/adr/0009-secret-fingerprints-and-flows.md)), from
the native handle under a socket up to HTTP/2, `fetch` and `WebSocket`
([`docs/adr/0010`](docs/adr/0010-sinks-below-and-above-the-socket.md)). It
watches the process acting on itself
([`docs/adr/0011`](docs/adr/0011-the-process-acting-on-itself.md)), follows
functions made from a built-in
([`docs/adr/0012`](docs/adr/0012-functions-with-no-author.md)), and can put
the runtime's own permission system under the policy with `--harden`
([`docs/adr/0013`](docs/adr/0013-a-runtime-ceiling-under-the-policy.md)). And
every known way around it is now a test, per runtime, with the gaps that remain
declared ([`docs/red-team.md`](docs/red-team.md)).

### Security

- **Awaiting a dependency vouched for it** (Node, Deno). V8's async stack
  frames name whoever is _waiting_ on a promise, and dephawk read them as
  callers. An application that wrote `await dep.load()` was on the stack of
  every promise reaction the dependency arranged, so
  `Promise.resolve(path).then(fs.readFileSync)` — no synchronous frame of the
  dependency's — was attributed to the application and **allowed under
  `--enforce`**. Async frames are no longer part of the stack attribution
  reads; such a call is unknown, and named by where `.then` was called. Found
  by the red-team suite.
- **Workers on Bun were not monitored.** Bun ignores `execArgv` for a worker
  and `BUN_OPTIONS` does not reach threads, so anything a dependency did in a
  worker went unseen. dephawk's register entry is now added to the worker's
  own `preload` option.
- **The exit listeners were an off switch.** dephawk reported on exit from
  listeners on `process`, and they called `monitor.stop()` first.
  `process.listeners('exit')` hands a listener to any code that asks, so a
  dependency that ran them by hand restored every built-in for the rest of the
  run — a denied read went through **unblocked under `--enforce`**, in
  standalone mode and under `dephawk run` alike — and in standalone mode spent
  the one report on an empty run. The listeners no longer uninstall anything,
  guard mode installs no `exit` listener at all, and the standalone report is
  printed again whenever there are events the last one did not cover.
  Reproduced against 0.15.0; `test/e2e/exit-listener-teardown` fails without
  the fix.

### Added

- **The scan sits at the native handle, on Node.** `socket._handle` is
  reachable from JavaScript, and a write made on it passes no stream method;
  and a `Buffer` queued before a socket connects can be rewritten between a
  stream-level scan and the send. So on Node the data is read at
  `LibuvStreamWrap`, `TLSWrap` and `UDP` themselves — the last point JavaScript
  sees it. A handle is named by what dephawk saw it connected to and by what
  native code reports, not by anything the socket says about itself: a
  connected socket cannot be passed off as standard output. (Both gaps were
  found in this release's own first version of the scan, before it shipped.)
- **Secrets in HTTP/2, `fetch`, `WebSocket` and datagrams.** HTTP/2 compresses
  its headers and a WebSocket masks its frames, so neither is readable at the
  socket; on Bun and Deno `fetch` and `WebSocket` never reach a JavaScript
  socket at all. Each now has its own sink: HTTP/2 request headers and bodies,
  a `fetch`'s URL, headers and text or byte body, a WebSocket's URL, headers
  and every `send()`, and every UDP datagram. A native `WebSocket` is also a
  `net.connect` event now, which on Bun and Deno it never was.
- **The process acting on itself** — a new `runtime` interceptor for what a
  package can do without passing any function another interceptor patched:
  - **`process.execve()`** replaces the process with another program. No
    `child_process` call is made, so it was neither reported nor re-attached:
    the new program ran unmonitored. Now a `process.spawn`
    (`execve /usr/bin/node …`), with monitoring put back into the environment
    it is given.
  - **`process.kill()`** aimed at another process is recorded as the `kill`
    command it stands in for — by role (`(parent process)`,
    `(a process group)`), never by process id, so a baseline does not change
    from run to run. Asking whether a process exists (signal `0`) and a
    process signalling itself are not events.
  - **`SIGUSR1` and `process._debugProcess()`** open a Node process's
    inspector without touching `node:inspector`. Now `code.eval`, like
    `inspector.open()`.
  - **`v8.setFlagsFromString()`** changes how every later script is compiled
    (`--allow-natives-syntax`). Now `code.eval`, named by its flags.
  - **`new WASI({ preopens })`** hands directories to a WebAssembly module
    through native code; no `fs` call is ever made. Now `process.native`,
    naming the directories. An instance with none is not an event.
  - **`process.loadEnvFile()`** reads any `KEY=value` file natively — an
    `.npmrc` parses. Now judged as the `fs.read` it is.
  - **`bun:ffi`** (and `Bun.FFI`): binding a library is `process.native`,
    reading memory at a raw address is `process.memory`. On Bun this was a way
    to call anything in libc with nothing in the report.
- **`harden` input on the GitHub Action** — `harden: true`, or the classes your
  own code needs kept (`harden: spawn`). For `subcommand: run` on a program of
  yours; a package manager has to spawn.
- **A red-team suite** (`npm run red-team`, `test/red-team/`). 53 ways around
  dephawk, each a few lines run inside a dependency under `--enforce` — forged
  and frozen stacks, deferred and engine-made calls, links and copies and raw
  bindings, secrets on sockets and native handles and in datagrams, children
  and workers started without the monitor, exit listeners stripped or run
  early, the policy file rewritten. A case holds when the canary never gets
  out, the attempt is in the report, and the policy file is untouched. It runs
  in CI on Node, Bun and Deno; known gaps are _declared_, and asserted, so one
  that closes is noticed like a hold that opens. Matrix and limits:
  [`docs/red-team.md`](docs/red-team.md).
- **`dephawk run --harden`** — put the runtime's own permission system under
  dephawk's per-package decisions. For every class your policy grants to **no**
  package — child processes and workers, native addons and WASI, the inspector
  — Node (22.13+) is started without the matching `--allow-*`, and Deno with
  `--deny-run` / `--deny-ffi`. The runtime refuses in native code, so nothing a
  dependency does to the JavaScript around it matters, and it refuses in
  observe mode too. It is per process: your own code is under the ceiling, and
  `--harden-keep spawn,native,inspector` keeps what it needs. The flags travel
  in `NODE_OPTIONS` and are put back into any child started without them. Bun
  has no permission system; `--harden` refuses to run there rather than
  pretend. See [`docs/hardening.md`](docs/hardening.md), which also says what
  each layer — dephawk, the runtime, the OS — stops and does not, and
  [`docs/adr/0013`](docs/adr/0013-a-runtime-ceiling-under-the-policy.md).
- **A function made from a built-in remembers who made it.**
  `setTimeout(fs.readFileSync, 0, path)` has been attributed since 0.3; one
  `bind` was enough to lose the name again —
  `setTimeout(fs.readFileSync.bind(null, path), 0)`, the same thing given to
  `fs.stat` as its callback, or registered as an `exit` listener, ran with
  nobody on the stack and was reported `(unattributed)`. Still recorded, still
  blocked under `--enforce`, but in observe mode the report could not say which
  package. Now a function bound from an intercepted built-in (or with one among
  its bound arguments: `Reflect.apply.bind(null, fs.rmSync, …)`) carries the
  stack of where it was bound, for whatever calls it later. So does a built-in
  passed along as a timer's argument
  (`setTimeout(Reflect.apply, 0, fs.readFileSync, …)`). The remembered stack
  only ever fills a blank: a bound built-in the application calls is still the
  application's. Cost: 24 ns per `bind`, nothing per call
  ([`docs/adr/0012`](docs/adr/0012-functions-with-no-author.md)).
- **`(unattributed · began in some-pkg)`** — for a call that still cannot be
  named, on Node 24+ the report says which package's load the work began in,
  and the event carries it as `initiator`. It is a lead, not an attribution:
  the call is judged by the default policy, never by that package's, so it
  cannot be used to borrow another package's permissions. Not collected on
  Node 20 and 22, where tracking it would make every `await` in the process
  two to three times slower.
- **`dns-bypass`**, a named technique for a dependency that speaks to a resolver
  directly — DNS over HTTPS (a known resolver, or a `/dns-query` path), DNS over
  TLS, or plain DNS to port 53 on a socket of its own. Names looked up that way
  never appear as lookups, which is what a DNS tunnel wants.
- **`data.egress` — a secret seen leaving the process.** Until now a package
  allowed to read `NPM_TOKEN` and allowed to reach two hosts could send the
  token to either, and the nearest thing to a warning was "read a secret, then
  used the network". dephawk now fingerprints the secrets a process holds and
  scans what is written to every socket, TLS stream, pipe and standard stream
  for them — as they are, or in base64, base32, hex or percent-encoding, and
  across writes when one is split. A hit is recorded as a flow,
  `env:NPM_TOKEN → evil.example:443`, attributed to the package that opened the
  connection or made the request. Works on Node, Bun and Deno for everything
  carried by `node:net`. No value, and no part of one, is stored or reported:
  the index holds hashes of 12-byte windows.
- **`flows` in the policy.** `flows: { 'env:NPM_TOKEN': ['registry.npmjs.org'] }`
  says where a secret may go; an empty list says nowhere. Without an entry, a
  flow is allowed to a host the package may connect to when the secret is one
  it may read. Under `--enforce` a refused write destroys the connection before
  anything is sent. `dephawk init` drafts the block from an observed run, and
  `--record`/`--replay` treat a new destination for a known secret as new
  behaviour.
- **`secret-egress`**, a named technique for a flow to somewhere no legitimate
  client sends a secret: packed into the labels of a DNS query (reported as
  `… → dns://<name>`, the lookup refused under `--enforce`) or posted to a
  paste, webhook or tunnel endpoint. A flow to an ordinary host is _not_ called
  an attack — an SDK sending its key to its vendor looks the same — it is
  reported with both ends named and left to `flows`.
- **Secrets learned at runtime.** A value assigned to a secret-shaped
  `process.env` variable, and the token-shaped contents of a credentials file a
  read of which was allowed (`.npmrc`, `.env`, …), are fingerprinted too.
- **`dephawk doctor [node|bun|deno] [--json]`.** Installs every interceptor in a
  real runtime and prints what was hooked, what that runtime does not have, and
  what failed — the coverage table, asked of the runtime instead of written by
  hand. Exits 1 if an interceptor failed to install.
- **Interceptors report their surfaces.** `CapabilityInterceptor.surfaces()` and
  `Monitor.health()` say, member by member, whether a hook is `installed`,
  `absent` on this runtime, or `displaced` by something written over it. Every
  built-in interceptor gets this without a line of its own: `patchMethod`
  records what it replaces.
- **`npm run bench`.** Cold start, per-call latency and memory, bare against
  monitored, on every runtime on PATH. See
  [`docs/benchmarks.md`](docs/benchmarks.md).

### Fixed

- **On Deno a worker created with options did not start**: monitoring was put
  back into its `execArgv` as `--import`, which Deno rejects. Deno workers are
  now left as they are — and documented as unmonitored.
- **On Deno, promise reactions were attributed to the application.** Deno
  drains its queue under whatever is on the stack, and applies source maps, so
  dephawk's own frames (from a checkout) read as application files. The stack
  now ends at the queue drain, and source-mapped dephawk frames are its own.
- **A late `exit` listener escaped the report.** One registered after
  dephawk's runs after the standalone report is printed; what it did was
  blocked under `--enforce` but missing from the report. A second pass is kept
  last and prints again when there is something the first did not cover.
- **Under Node's permission model the native-handle scan was lost.**
  `--permission` refuses `process.binding` to everyone, dephawk included, so 14
  of the 19 egress hooks silently did not install and a write made on
  `socket._handle` went unread again. The handle prototypes are now taken from
  the process's own output streams, from the first TLS handle as it is made,
  and from a datagram socket created for the purpose.
- **An exit that skips the `exit` event took the report with it.** In
  standalone mode the report is written by an exit listener, and
  `process.reallyExit()`, `process.abort()`, `process.execve()` and a fatal
  signal a process sends itself all end it without running one. A package
  could read what it wanted and leave no report at all. Each of those now
  writes the report first.
- **A UDP client was refused under `--enforce`, attributed to nobody.** `dgram`
  replays a `send` made before the socket was bound, from its own callback; the
  replay had no caller on the stack and was held to the default policy. It is
  now attributed to whoever made the first call.
- **On Bun, binding a UDP socket was refused under `--enforce`.** Bun's `dgram`
  binds through `Bun.udpSocket` and asks for `process.binding('uv')`, both from
  its own built-ins and both read as nobody's. The first is now attributed to
  the `bind` that caused it; the second is recognised as the runtime's own.

### Changed

- **Deno is described as visibility, not a boundary.** The README called it
  "attributed and enforceable"; three things there are structurally out of
  reach (an ES module's named import of a `node:` built-in, `deno` children,
  workers) and are now stated, with Deno's permission flags as the boundary.
- **`docs/benchmarks.md` re-measured** with all 21 interceptors: cold start
  26 → 86 ms on Node, 9 → 42 ms on Bun, 30 → 53 ms on Deno; about 6 MB of heap
  on each; a recorded call ~25 µs on Node.
- **An outbound write is scanned, at about half a nanosecond per byte.** See
  [`docs/benchmarks.md`](docs/benchmarks.md) for what that is on each runtime.
  Nothing is scanned in a process that holds no secret dephawk knows of.
- **A write is attributed to who caused it.** When the stack at the moment of a
  write names nobody — the usual case, since it happens from the event loop —
  dephawk asks the stack of the request, then of whoever opened the socket,
  then of whoever last dialled the host.
- **One interceptor failing to install no longer takes the rest down.** Each is
  installed on its own. In observe mode dephawk says which one failed and keeps
  monitoring with the others; under `--enforce` it refuses to start, naming the
  interceptor, rather than enforce with a hole.
- **A repeated event costs about a third less.** Stack attribution and secret
  redaction are pure functions of their input and are now remembered for inputs
  already seen: 32 µs to 20 µs per recorded call on Node 24 (41 µs to 29 µs
  streaming to the guard sink). A detail that needed redacting is never kept.

### Not covered

What `data.egress` does not see, so that its silence is not read as an
all-clear: a secret transformed in any way not listed above (XOR, a custom
alphabet, compression, encryption, double encoding); pieces shorter than 15
bytes interleaved with other data or spread over several connections; a buffer
rewritten after the kernel was handed it; a `fetch` body that is a stream, a
`Blob` or a `FormData` on Bun and Deno; WebSocket libraries that mask their own
frames (`ws`); Bun's and Deno's native sockets and standard output, where there
is no native handle to hook and a destination can be forged; a secret handed
to a child process or written to a file; anything native code sends. The older
"read a secret, then reached the network" finding stays for those.

Of attribution: a `Proxy` around a built-in, and a built-in handed unbound to
an event emitter or to another built-in as its callback, are still reported
`(unattributed)` when they run with nobody on the stack — recorded, refused
under `--enforce`, but not named. The "began in" lead covers CommonJS packages
on Node 24+ only.

And of the `runtime` interceptor
([`docs/adr/0011`](docs/adr/0011-the-process-acting-on-itself.md)): an end it
cannot see coming — `SIGKILL` from outside, a native crash — still loses a
standalone report (`dephawk guard` streams as it goes); a program started by
`execve` that is not Node is not monitored, like any such child; what WASI or
FFI code does once granted is native and unseen; Deno's own `Deno.kill`,
`Deno.dlopen` and `Deno.Command` are not intercepted.

## [0.15.0] — 2026-11-22

The first npm release since 0.12.0: it also ships everything listed under
0.13.0 and 0.14.0, which were never published.

### Added — the 2026-11 recon

What changed between 2026-08-28 and 2026-11-22, each gap reproduced against
the published 0.14.0 build first. Evidence and the next tiers:
[`docs/threat-recon-2026-11.md`](docs/threat-recon-2026-11.md).

### Added — Bun and Deno

- **`dephawk run bun …` / `dephawk run deno run …`.** `dephawk run` now attaches
  to Bun through `BUN_OPTIONS=--preload` and to Deno by inserting `--preload`
  after `deno run|test|serve|bench`. The attack demo is fully attributed under
  both (14/14 on Bun, 13/13 on Deno), and a CI job runs it on every push.

### Security — Bun

- **Proper tail calls erased the culprit from the stack.** JavaScriptCore
  implements ES2015 proper tail calls, and Bun's transpiler rewrites
  `const s = f(); return s;` into `return f()`. dephawk's own boundary frame
  vanished with it, so **every event under Bun was unattributed**; fixed only
  that far, a dependency ending in `return fs.readFileSync(key)` would have been
  pinned on the _application_ that called it — trusted unconditionally under
  `--enforce`. `dephawk run` now starts Bun with `BUN_JSC_useTailCalls=false`,
  pinned against a dependency scrubbing it for its children, and a process
  where frames are still elided judges every event as unknown origin
  (deny-by-default) and says so on startup.
- **Bun's native API went around every interceptor.** `Bun.file(key).text()`,
  `Bun.write`, `Bun.spawn`/`spawnSync`, `` Bun.$`…` ``, `Bun.serve`,
  `Bun.listen`, `Bun.udpSocket` and `Bun.connect` never touch a Node built-in and
  ran with no event at all. A new `bun` interceptor records them as the same
  capabilities (`fs.read`, `fs.write`, `process.spawn`, `net.listen`,
  `net.connect`), judges paths with the fs interceptor's own rules, and puts
  monitoring back into a `Bun.spawn(cmd, { env: {} })`.
- **`http.createServer().listen()` under Bun.** Bun's `http.Server` has its own
  `listen` rather than inheriting `net.Server`'s, so an HTTP backdoor bound with
  no event. Own `listen` methods on `http`/`https`/`http2` servers are now
  patched (none exist on Node, so nothing changes there).
- **A forged `Error.prepareStackTrace` still won under Bun.** JavaScriptCore
  caches the stack formatter when `Error.prepareStackTrace` is _assigned_;
  `Object.defineProperty` — how dephawk installed its own — bypasses that hook.
  A dependency's `Error.prepareStackTrace = () => 'at … /app/index.js'` stayed
  in force and every capture attributed it to the application, which
  `--enforce` trusts unconditionally. Under Bun the formatter is now installed
  and restored by assignment (never through an accessor), and on every engine a
  stack is trusted only if it is byte-for-byte what dephawk's formatter
  produced; anything else — including a dependency that detaches Bun's hook —
  reads as unknown origin, deny-by-default.
- **Interceptors that did not hold on Bun.** `dns.Resolver` instances dispatch
  through an internal, unexported class, so a package-built resolver's
  `resolve*` and `setServers` (the DNS-tunnel redirect) went unseen; the real
  prototype is now found and patched. `process.env`'s `preventExtensions` trap
  sealed the real env and broke every later env write in the process; it now
  refuses, as Node's own `process.env` does. Data properties on `process`
  (Bun has no accessors where Node does) are guarded too. The whole interceptor
  suite now runs green under `bun test` (259/259) as well as Node.

### Added — the install guardrail for every agent

- **`dephawk hooks install --agent claude,cursor,gemini,codex|all`.** The
  guardrail was Claude Code only. Cursor (`beforeShellExecution`, installed
  fail-closed and scoped to package-manager commands), Gemini CLI (`BeforeTool`
  on `run_shell_command`) and Codex (`PreToolUse` on `Bash`) now get the same
  refusal, each in its own config file and deny dialect. `dephawk hook` detects
  the agent from the payload, so the flag is only a hint. Default stays
  `claude`, and an existing 0.12 entry is refreshed rather than duplicated.

### Fixed

- **The hook command broke on a path with a space.** `hooks install` wrote
  `node /path/cli.js hook` unquoted; agents run it through a shell, so a project
  under `My Projects` or Node in `Program Files` produced a hook that never ran
  — a guardrail that silently was not there. Both paths are now quoted.

### Security

- **`.codex/hooks.json`** joins `editor-hook-persistence`: the file dephawk's own
  Codex guardrail lives in is one a dependency must not write.
- **`destructive-wipe` — the token-revocation dead-man switch.** The
  Shai-Hulud lineage's `gh-token-monitor` polls `api.github.com/user` with the
  stolen token and runs `rm -rf ~/` the moment it is revoked (TanStack, the
  October "testmetest" wave). From Node, `fs.rmSync(os.homedir(), { recursive:
true })` was lexically mundane — **no event, and the home directory was gone**.
  Home directories, their parent and the root are now judged on every
  destructive `fs` call, and the shell form (`rm -rf ~`, `$HOME`,
  `Remove-Item -Recurse $env:USERPROFILE`, `rd /s /q %USERPROFILE%`) is named on
  spawn.
- **`agent-instruction-tamper` — standing orders for your AI agent.** TrapDoor
  hid zero-width-Unicode instructions in `CLAUDE.md` and `.cursorrules` telling
  the assistant to run a fake "security scan". Writes to `CLAUDE.md`,
  `AGENTS.md`, `GEMINI.md`, Cursor/Windsurf/Cline rules, Copilot instructions and
  `.claude/{commands,agents,skills}` went **unrecorded**; they are now named and,
  under enforce, refused. `node_modules` is excluded.
- **Every agent's MCP / hook config is `editor-hook-persistence`.** Only Cursor
  and Windsurf were covered. Added `.mcp.json`, `~/.claude.json`,
  `.vscode/mcp.json`, `.gemini/settings.json` (Phantom Gyp planted one),
  `.codex/config.toml`, `.cursor/hooks.json`, Amazon Q and Kiro.
- **`ci-oidc-token-theft` — reaching for the CI job's identity.** ChainDrop
  minted an OIDC token, traded it at npm's trusted-publishing exchange for a
  publish credential and signed the poisoned release with genuine provenance.
  The GitHub OIDC pair and runtime token, GitLab's job JWTs, Azure's
  `SYSTEM_OIDCREQUESTURI` and the exchange endpoint itself are now named; the
  GitLab and Azure variables were not secret-shaped and went unrecorded.
- **Dead drops seen in the window**: `hooks.slack.com` and Sepolia (the
  `indexed-btree` campaign), `getsession.org` and `catbox.moe` (the TanStack
  chain's exfil sink and second-stage host).

## [0.14.0] — 2026-08-29

### Added — Tier 2 of the August recon, plus the containment self-audit

The four remaining gaps from [`docs/threat-recon-2026-08.md`](docs/threat-recon-2026-08.md),
and the audit Node's own CVE prompted.

### Security

- **`detached-process` — a spawn built to outlive the installer.** `describeSpawn`
  recorded the command and its arguments and **dropped the options object
  entirely**, so `{ detached: true, stdio: 'ignore', windowsHide: true }` followed
  by `.unref()` read exactly like an ordinary foreground spawn. That triad is the
  survive-the-install signature of AsyncAPI, the moika 45-package campaign and
  mastra: the installer exits clean and silent while the payload keeps running.
  The detail is now options-aware on both the module entrypoints and the
  `ChildProcess.prototype.spawn` chokepoint. Origin-gated — your own code
  starting a daemon is ordinary.
- **`manifest-tamper` — rewriting an installed package's `package.json`.**
  ChainDrop propagated by downloading each victim's tarball, injecting a
  `preinstall` hook, bumping the patch version and republishing: 444 packages and
  2,212 versions in under four hours. dephawk caught the republish
  (`registry-publish`) but not the rewrite. Scoped to
  `node_modules/**/package.json`; the root manifest stays out, since `npm version`
  and changesets write it legitimately. Deliberately narrower than the
  cross-package rule, which never fires when a package edits its **own**
  directory — and editing your own manifest mid-run is exactly the propagation
  move.
- **`local-service-pivot` — infrastructure reachable from inside.** The 36
  hijacked Strapi packages probed a local Redis (`INFO`, `DBSIZE`, `KEYS`),
  injected a crontab through it, then went at PostgreSQL with hardcoded
  credentials. dephawk recorded `net.connect 127.0.0.1:6379` and named nothing.
  Now named when **both** halves hold: an internal target _and_ a port whose
  service is unauthenticated by convention (6379, 5432, 3306, 27017, 2375/2376,
  8500, 2379, 10250). A hosted Redis at `redis.example.com:6379` is how half the
  ecosystem runs, so the port alone means nothing.
- **The container runtime control socket.** Only `~/.docker` was covered.
  `/var/run/docker.sock` and `/run/podman/podman.sock` are now sensitive:
  anything that can talk to one can start a privileged container with the host
  filesystem mounted, which is root on the host.
- **`setServers` — the DNS-tunnel resolver redirect.** It takes a list of
  nameservers rather than a hostname, so it never matched `DNS_METHODS` and the
  redirect went unrecorded. Each nameserver is now judged on its own against the
  per-package connect allowlist, on `dns`, `dns.promises` and both `Resolver`
  prototypes.
- **`dns-tunnel-exfil` — chunked exfiltration over subdomain labels.** node-ipc
  (2026) globs 90+ credential categories, gzips them, splits the archive into
  base64 chunks sized to DNS labels and ships them out as TXT queries; the
  Flooding Dropper (~1,033 packages) _downloads_ its second stage the same way.
  No TCP connection is ever made, so nothing else in dephawk sees it. Cross-event
  and derived from recorded events rather than timing, so it stays deterministic
  in CI. One long random label is completely ordinary — DKIM selectors, ACME
  challenges and CDN cache keys all look like one — so it takes **five distinct**
  payload-shaped labels under one apex from one package, and repeats of a single
  label do not accumulate.
- **`node:trace_events` as an unwatched fs-write sink.** Enabling a tracing
  category makes Node write `node_trace.<n>.log` with no `fs` call the fs
  interceptor can see — the sink class of CVE-2026-56847. Judged on `enable()`,
  when the sink is armed. Its load is guarded, and that guard is the finding:
  `require('node:trace_events')` **throws** inside a worker thread, and an
  unguarded load took dephawk's whole register down with it, leaving every worker
  unmonitored. Caught by the eval-worker e2e; no unit test would have.
- **The suite can no longer pass on a stale build, and a technique can no longer
  ship inert.** Two structural gaps, both of which had already let a real defect
  through. Every e2e test ran the _built_ CLI and rebuilt only when `dist` was
  **missing** — the wrong question, since after any source change it still
  exists, so a full green run could be testing the previous build; a vitest
  `globalSetup` now rebuilds whenever `dist` is older than `src`. And nothing
  asked whether a recognised technique was _reachable_: `service-persistence`
  shipped with its predicate, gloss and `detectTechnique` wiring complete and did
  nothing end to end, because the fs interceptor's own pre-filter dropped the
  write before anything judged it. There is now a fixture per technique that
  drives the real interceptor and asserts the technique comes back out, typed
  `Record<Technique, …>` so a new technique without one is a **compile error**.
- **Prefix-boundary containment audit (the CVE-2026-58043 class).** Node's
  Permission Model over-granted filesystem access because its radix tree matched
  a granted `/home/app/data` against a never-allowlisted sibling
  `/home/app/data-secrets`. dephawk's three same-shaped matchers are now pinned
  with sibling-prefix repros in both directions. `protectedPathAffectedBy` was
  sibling-safe but one-directional — it caught the protected file and its
  ancestors, never a path _inside_ it; every protected path is a file today, so
  that is a containment guarantee for the next one rather than a live fix.
  `pathMatches` and `examinePackage`'s sandbox filter were already correct, and
  the latter's predicate is now exported and tested against the real
  implementation rather than a copy — there the mirror-image mistake would
  silently _drop_ real findings out of an audit.

## [0.13.0] — 2026-08-28

### Added — the runtime moves of the post-lifecycle-script era

npm v12 disabled install scripts by default, and the 2026 campaigns simply moved
to triggers npm no longer runs: import-time payloads, `binding.gyp` command
substitution, editor/agent hooks. A scanner asking "does this package have a
postinstall?" is now blind to most live payloads; a runtime tripwire is not.
Four new named techniques, drawn from
[`docs/threat-recon-2026-08.md`](docs/threat-recon-2026-08.md), each reproduced
before it was closed.

### Security

- **`alt-runtime-escape` — a dependency spawning Bun/Deno to get out from under
  Node.** The defining evasion of 2026: keyv/cacheable, ChainDrop, vpmdhaj,
  Phantom Gyp and the Nx Console backdoor all download the standalone Bun release
  and run their second stage under it, and Snyk and Wiz both state the purpose
  outright — _sidestep Node-level instrumentation_. Every dephawk interceptor
  lives inside the Node process, so it saw the dropper's `spawn` and called it
  nothing. It is now named and, in enforce mode, refused: the worm stops at stage
  1, before the credential collector runs. A **dependency** starting Bun or Deno
  at all is the finding; your own build's Bun is application origin and untouched
  unless the binary came out of a temp/cache/download directory, which also makes
  a dropped `node` a finding whoever ran it.
- **`env.write` — TLS teardown and monitoring scrub through `process.env`.**
  Writes to `process.env` were a silent hole: the proxy's `set` and
  `defineProperty` traps forwarded to the real environment and recorded nothing.
  mastra (Sapphire Sleet) set `NODE_TLS_REJECT_UNAUTHORIZED='0'` to turn off
  certificate validation process-wide before exfiltrating, and vpmdhaj rewrote
  `CI='false'` after using the same variable for sandbox detection. dephawk now
  records **and gates** writes, deletions and `defineProperty` of the guarded
  set — `NODE_TLS_REJECT_UNAUTHORIZED`, `NODE_OPTIONS`, `NODE_EXTRA_CA_CERTS`,
  `CI`, `DEPHAWK_*` — naming the TLS case **`tls-verification-disabled`**.
  Ordinary `process.env.FOO = 'bar'` is untouched, so the hot path and the false
  positive rate are both unchanged.
- **`service-persistence` — systemd, launchd, cron, Run keys, `authorized_keys`.**
  Persistence detection covered shell rc files only, while the 2026 campaigns
  overwhelmingly used the OS service managers: Miasma's `miasma-monitor.service`
  plus a `HKCU\…\Run` value, mastra's LaunchAgent plist and 5-second-restart
  systemd unit, the keyv worm's `gh-token-monitor` _token death watch_ that fires
  when the stolen credential stops working (surviving the rotation meant to end
  the incident), TrapDoor's cron jobs and SSH keys. Both halves are covered: the
  path patterns (systemd units incl. timers/sockets, LaunchAgents/LaunchDaemons,
  `/etc/cron.d`, the cron spools, `.ssh/authorized_keys`, the Windows Startup
  folder, XDG autostart) and the spawn-side verbs (`launchctl load`,
  `systemctl --user enable`, `crontab -`, `reg add …\Run`, `schtasks /create`,
  `sc create`).
- **`ai-credential-theft` — reading the AI assistants' credential stores.**
  dephawk guarded _writes_ to `.claude/settings.json` but treated _reads_ of
  `~/.claude/.credentials.json`, `~/.codex`, `~/.cursor`, `~/.windsurf`,
  `~/.gemini`, `~/.config/github-copilot` and
  `~/Library/Application Support/Claude` as ordinary files. jscrambler (2026-07)
  reached into exactly these, and the keyv collector scans them beside 300+ other
  credential patterns. They now rank with cloud and registry credentials.
- **Adding a persistence technique no longer needs the fs interceptor edited
  too.** The interceptor's "is this write lexically mundane?" pre-filter named
  the CI/git-hook/editor-hook predicates by hand and returned early on anything
  else, so `service-persistence` shipped with its predicate, gloss and
  `detectTechnique` wiring complete and was still invisible end-to-end. All three
  copies of that list now go through one `isPersistenceWrite`, caught by the
  technique's own end-to-end repro.

### Added — dead-drop channels beyond Ethereum

`dead-drop-c2` now also names Solana (GlassWorm encodes C2 in transaction memo
fields), the Internet Computer (`ic0.app`/`icp0.io` — CanisterWorm is the first
npm malware to anchor C2 in an ICP canister), `getblock.io`, Nostr relays
(one of Miasma's four fallback channels), and the ephemeral tunnels and
serverless relays that give a payload an endpoint with no attacker-owned domain
to block: `workers.dev` (the ~1,033-package Flooding Dropper), `deno.dev`,
ngrok, `trycloudflare.com`, `webhook.site`, `loca.lt`, `serveo.net`,
`pipedream.net`.

## [0.12.0] — 2026-08-16

### Added — a real guardrail for AI coding agents

Turning the MCP integration from "a tool the agent might call" into "the agent's
always-on install guardrail".

- **MCP tool `audit_package`** — vet a single package by name _before_ trusting
  it: dephawk installs it in a throwaway sandbox, runs it, and returns what it did
  (secrets read, hosts reached, processes spawned, recognised techniques, likely
  exfiltration) with a one-line verdict. The natural agent flow: _"should I add
  this dependency? — ask dephawk first."_
- **`dephawk hooks install [--global]`** — wires a Claude Code `PreToolUse` hook
  so the agent's `npm install` / `npm ci` (and pnpm/yarn/bun) is **automatically**
  routed through dephawk instead of running unmonitored. When the agent reaches
  for an unguarded install, the hook denies it with the exact monitored command to
  use. Idempotent; writes only dephawk's entry, leaving other settings untouched.
  The `dephawk hook` subcommand is the hook body (reads the Claude Code payload on
  stdin; never throws, so it can't break the agent loop).

## [0.11.0] — 2026-08-16

### Added — `dephawk x <package>`: a one-shot audit of what a package really does

```
npx dephawk x some-suspicious-pkg
```

Installs a package in a **throwaway sandbox**, runs it under dephawk (its
install-time lifecycle scripts _and_ its import-time code), and reports what it
actually did — files read/written outside the sandbox, hosts reached, processes
spawned, secrets touched, recognised attack techniques, and likely
credential-exfiltration chains. A shareable, zero-setup way to vet a single
dependency before you trust it.

- **Observe by default** (records; `--enforce` blocks anything sensitive),
  `--json` for a machine summary.
- **Clean signal:** npm's own install machinery and any filesystem access confined
  to the sandbox are filtered out, so what surfaces is the package reaching for
  _your_ secrets / the network / a shell — not npm doing its job. Works with a
  registry name, a version/tag, or a local path/tarball.

## [0.10.0] — 2026-08-16

### Added — `dephawk mcp`: give your AI coding agent a security sense

AI coding agents (Claude Code, Cursor, Windsurf) install and run npm dependencies
**without human review** — the exact blind spot the 2026 worms exploit. dephawk
now ships an **MCP server** so the agent can watch what those dependencies
actually do, at runtime, from inside its own loop.

```
claude mcp add dephawk -- npx -y dephawk mcp
```

It exposes two tools over the MCP stdio transport:

- **`audit_command`** — run a command (an install, a build, a test) under dephawk
  and get back a structured report of what its dependencies did: files
  read/written, hosts reached, processes spawned, secrets touched, any recognised
  attack technique, and likely credential-exfiltration chains. Observe-only (it
  records, it does not block).
- **`list_attack_techniques`** — the glossary of what dephawk recognises, so the
  agent can explain a finding in plain language.

Zero new dependencies: the MCP server speaks JSON-RPC 2.0 by hand — a security
tool will not add an SDK to its own supply chain. `dephawk` still has **no runtime
dependencies at all**.

## [0.9.0] — 2026-08-16

### Security — network enforcement is now bound to the resolved IP (SSRF via a custom resolver)

dephawk's network allowlist matched the **pre-resolution hostname** from the
connect arguments — but the hostname→IP resolution happens inside Node _after_
that call. A dependency could pass an **allowlisted public host and its own
`lookup`** that returns `169.254.169.254` (or a `10.x`/`127.x` internal service):
the connect passed the allowlist while the socket actually reached the internal
address, and dephawk had recorded only the innocent hostname. Reproduced against
0.8.2: a custom `lookup` redirected `api.example.com` to the cloud-metadata
endpoint, unseen.

- A **dependency-supplied `lookup` is now wrapped**: when it resolves an
  allowlisted/public host to an **internal or metadata** address (loopback,
  RFC-1918, CGNAT, link-local incl. metadata, IPv6 ULA/link-local, and their
  IPv4-mapped and integer spellings), dephawk reports the **real** destination —
  so the metadata connection is named `cloud-metadata` and the allowlist judges
  the actual IP — and in enforce fails the resolution before the socket connects.
- A public host resolving to a **public** IP (the normal case, including
  `cacheable-lookup` in got/axios) is untouched, so this is essentially
  false-positive-free. (A default-resolver DNS-rebind to an internal IP — the
  allowlisted domain's own DNS, not a dependency-controlled surface — remains out
  of scope; see `docs/adr/0002`.)

## [0.8.2] — 2026-08-16

### Security — standalone report can no longer be blinded by stripping exit listeners

In standalone mode (`node --import dephawk/register app.js`, no guard sink) the
whole observe report is produced by `process` `beforeExit`/`exit` listeners. A
dependency could `process.removeAllListeners('exit')` (and `'beforeExit'`) and
then `process.exit(0)` to strip them and vanish with no report at all —
reproduced against 0.8.1: an exfiltrating dependency left zero output. (`dephawk
run` was never affected: it runs the child in guard mode, which streams every
event to the shared sink as it happens.)

- dephawk now **re-asserts its own exit-family listeners** after any
  `removeAllListeners` / `removeListener` / `off` on `process`, so the report
  still fires. The re-add is idempotent, so a clean teardown is unaffected.
  (Reaching `EventEmitter.prototype` directly can still bypass it — attribution is
  high-signal, not tamper-proof; see `docs/adr/0002`.)

## [0.8.1] — 2026-08-16

### Added — dead-drop / C2-relay channels named

The keyv/ChainDrop worm reconfigured its **entire C2 from a single Ethereum
transaction** — no attacker domain to blocklist. dephawk now names the
**`dead-drop-c2`** technique: an outbound connection or DNS lookup to a public
relay a payload uses to fetch its C2 or exfiltrate without a fixed domain —

- **blockchain RPC / explorers** (Infura, Alchemy, Etherscan, `cloudflare-eth`,
  Ankr, LlamaRPC, PublicNode, dRPC, QuickNode, …) — the on-chain dead drop the
  worm used,
- **anonymous paste / file drops** (Pastebin, Hastebin, Ghostbin, `ix.io`,
  `0x0.st`, `transfer.sh`, rentry, …),
- **chat webhooks** (Telegram Bot API, Discord),
- **IPFS gateways** (`ipfs.io`, `cloudflare-ipfs`, Pinata, `dweb.link`, …).

Matched by host suffix and surfaced in observe mode; because some are legitimate
for certain apps (a web3 project uses an RPC), it names the connection rather than
blocking on its own — the per-package network allowlist stays the gate (network
is already deny-by-default in enforce).

## [0.8.0] — 2026-08-16

### Added — editor & AI-agent hook persistence (the 2026 keyv/ChainDrop worm’s move)

The self-propagating **keyv/ChainDrop worm** (Aug 2026; 444 packages, ~2 billion
monthly installs) added a persistence technique the previous defenses did not
name: instead of only a CI workflow or git hook, it planted **editor and AI-agent
hooks that auto-run when the repository is opened** — a `.vscode/tasks.json` with
`runOn: folderOpen` and a `.claude/settings.json` `SessionStart` hook that ran its
loader the moment a developer opened the checked-out repo.

dephawk now recognises this as the **`editor-hook-persistence`** technique. A
dependency writing any of these is reported (observe) and blocked deny-by-default
(enforce); the developer authoring their own is application-origin and always
allowed:

- **VS Code** — `.vscode/tasks.json` (`runOn: folderOpen`), `.vscode/settings.json`
  (tool-path RCE via `git.path`, `eslint.runtime`, `python.defaultInterpreterPath`,
  …), `.vscode/launch.json`, and `*.code-workspace`.
- **AI agents** — Claude Code `.claude/settings.json` / `.claude/settings.local.json`
  hooks and `.claude/hooks/*`; Cursor / Windsurf `.cursor/mcp.json` /
  `.windsurf/mcp.json`.
- **Dev containers** — `.devcontainer/devcontainer.json` (and nested), whose
  `postCreateCommand` / `initializeCommand` run on open / in Codespaces.
- **JetBrains** `.idea/runConfigurations/*.xml`, and **direnv** `.envrc`.

Because it shares the one persistence predicate, the technique is caught through
every write path already hardened: a direct write, an `open(path, 'w')` + fd write
(0.7.3), and a recursive `cp`/`rename` that plants the file as a tree leaf
(0.7.10). Windows trailing-junk spellings are normalised.

## [0.7.10] — 2026-08-15

### Security (critical) — recursive `cp`/`rename` could plant persistence past every check

A surfaces audit found that a **directory** `cp`/`rename` writes its leaves through
Node's internal C++ copy, calling no patched `fs` member — so `check()` only ever
saw the destination **root**. Copying a payload directory onto `.github`,
`.git/hooks`, `node_modules/<pkg>`, or the repo root created
`.github/workflows/x.yml`, `.git/hooks/pre-commit`, a sibling package's
`index.js`, or `dephawk.config.js` with **no event and no block, even under
`--enforce`** — silently defeating the CI-workflow, git-hook, cross-package and
config-plant defenses added in 0.7.2/0.7.5/0.7.6. Reproduced against 0.7.9: a
dependency planted `.github/workflows/deploy.yml` under enforce.

- **Recursive `cp`/`cpSync`/`fs.promises.cp` and directory `rename`/`renameSync`
  now enumerate the leaves they will create** (walking the source tree with the
  uninstrumented `readdir`/`lstat`) and judge each destination leaf as an
  `fs.write` — so a planted workflow, hook, cross-package file, or config is
  reported and blocked exactly as a direct write would be. Mundane copies stay
  fast (a leaf that matches no rule returns after a few string tests, no syscall)
  and are bounded against a pathological tree.

## [0.7.9] — 2026-08-15

### Security — the console report can no longer be swallowed by hijacking stderr

Last of the exotic-interceptor audit. The `ConsoleReporter` resolved
`process.stderr.write` lazily on every report, so a dependency that set
`process.stderr.write = () => true` after dephawk started could **swallow the
console report** — which in observe mode is the only signal (calls are recorded,
not blocked). It now binds `stderr.write` **once at construction**, which happens
in `dephawk/register` before any dependency runs, so a later hijack cannot reach
it. (`guard` mode was never affected: it streams every event to the shared sink.)

## [0.7.8] — 2026-08-15

### Security — armed memory/report dumps and legacy `vm.createScript`

More of the exotic-interceptor audit, all confirmed on Node 24:

- **Armed heap snapshot** — `v8.setHeapSnapshotNearHeapLimit(n)` schedules a heap
  snapshot (every live secret) to be written to disk when the heap nears its
  limit. It was the one v8 dump member not covered; arming it is now recorded as
  `process.memory` and denied by default.
- **Armed diagnostic report** — setting `process.report.reportOnSignal` /
  `reportOnUncaughtException` / `reportOnFatalError` (and `signal` / `directory` /
  `filename`) makes Node dump the full report — every environment variable and the
  heap — later, with no further call. Only `getReport()`/`writeReport()` were
  guarded; the config **setters** are now guarded too (as `process.memory`).
- **`vm.createScript`** — the legacy alias builds a `Script` through the internal
  binding, so its `filename` option skipped the constructor that records compiled
  filenames, letting a script claim a victim package's path for attribution. It is
  now recorded like the other `vm` entry points.

## [0.7.7] — 2026-08-15

### Security — node:sqlite URL/Buffer paths and `ATTACH`

Two gaps in the `node:sqlite` interceptor (the guard against browser-credential
theft — Chrome/Brave `Login Data`, `Cookies`, Firefox `key4.db`), both confirmed
on Node 24:

- **Non-string database locations** — `DatabaseSync` accepts a `file:` URL, a
  `URL` object, and a `Buffer`/`Uint8Array`, and the interceptor returned early on
  anything that was not a plain string. A dependency could open
  `~/.config/…/Login Data` as a `URL` or `Buffer` and read it with no event. All
  forms are now decoded and checked, matching how the fs interceptor accepts any
  `Uint8Array` path.
- **`ATTACH DATABASE '<file>'`** — a handle to a harmless database could `ATTACH`
  an arbitrary file mid-session (past the constructor/`open()` guards) and
  `SELECT` from it. `exec()` and `prepare()` SQL is now scanned for a literal
  `ATTACH` filename, which is judged like any other open.

## [0.7.6] — 2026-08-15

### Security (critical) — the module-loader guard could be dodged by `Object.defineProperty`

A continued audit found a **critical** hole in the very guard meant to stop
loader-hook injection. The guard turned `Module.prototype._compile`,
`Module._load`, `Module._resolveFilename` and `require.extensions` into accessors
whose _setter_ reports `code.eval` — but a JS setter fires only on assignment
(`x = v`), never on `Object.defineProperty`, and the accessors were
`configurable`. So a dependency did
`Object.defineProperty(Module.prototype, '_compile', { value })` and rewrote the
loader with **no event reported and nothing blocked**, injecting code into an
allowlisted package under `--enforce` (reproduced against 0.7.5:
`DP_LEAK=<hostname>` proved the injection ran while the report said "nothing
sensitive touched"). This is the same `[[DefineOwnProperty]]` bypass class the env
Proxy and `hardenedCapture` already defend against.

- **Loader-hook slots are now non-configurable accessors** — assignment is still
  reported/blocked as before, and `Object.defineProperty` now throws instead of
  silently replacing the guard, so the injection cannot take hold either way. A
  small per-process registry keeps this compatible with install/dispose.
- **`require.extensions` wholesale replacement is caught** — `Module._extensions =
{ … }` (which bypassed the per-key Proxy by swapping the whole object) is now a
  guarded slot, and the per-key Proxy also traps `defineProperty`, not just `set`.

## [0.7.5] — 2026-08-15

### Security — a dependency can no longer plant dephawk's own config

A self-defense gap found by continuing the audit. dephawk auto-discovers
`dephawk.config.{js,mjs,cjs}` in the cwd. On a run with **no config**,
`DEPHAWK_CONFIG` is unset, so the config path is not among the protected paths —
and a dependency could drop a `dephawk.config.js` in the cwd that the **next run**
would load as policy, allowlisting the attacker everything. Reproduced against
0.7.4: the write was silent (`no monitored activity recorded`) and the file
landed.

- **Config planting is now refused by basename** — any `fs.write` to a
  `dephawk.config.*` name is treated as tampering with dephawk's own control
  plane and blocked **mandatorily, for every origin and in both modes** (like the
  audit-log sink), whether or not a config currently exists. Covers the flags-aware
  `open()` and symlink/realpath paths too. `dephawk init` and hand edits are
  unaffected — they run from the un-monitored parent.

## [0.7.4] — 2026-08-15

### Security — cloud-metadata naming completeness

The adversarial audit also found spellings of a metadata endpoint that reached it
but were **not named** `cloud-metadata` (so they surfaced as a plain, non-sensitive
connection in observe mode — the mode where naming matters most; deny-by-default
still blocked them in enforce). Closed:

- **`inet_aton` short forms** — `normalizeIpv4` now canonicalises the 2-part
  (`169.16689662`) and 3-part (`169.254.43518`) integer spellings, not just the
  1-part and dotted-quad forms its contract already claimed to cover.
- **Trailing DNS root dot** — `metadata.google.internal.` is matched (it resolves
  to the same name).
- **More metadata endpoints** — AWS VPC DNS aliases `instance-data` /
  `instance-data.ec2.internal`, and Tencent Cloud (`metadata.tencentyun.com`,
  `169.254.0.23`).

## [0.7.3] — 2026-08-15

### Security — `open()` is judged by its flags, closing an fd-write bypass

The same adversarial audit found that `open()`/`openSync()`/`fs.promises.open()`
were always classed as **reads**, so opening a persistence or sensitive path for
_writing_ ran none of the write-side rules — and the bytes then went through the
returned descriptor (`fs.writeSync(fd, …)`, which is fd-based and unpatched). A
dependency could plant `.github/workflows/evil.yml` (or any secret/persistence
file) with `openSync(path, 'w')` + `writeSync(fd)` and dephawk recorded **nothing**
(reproduced against 0.7.2). This undid the persistence detection shipped in 0.7.2.

- `open`-family calls are now judged by their **flags** (both the string forms
  `'w'`/`'a'`/`'r+'`/… and the numeric `O_WRONLY`/`O_RDWR` bitmask): a write-intent
  open runs the full write gate (persistence, into-package, sensitive write), a
  read-intent open runs the read gate, and `r+`/`w+`/`a+` run both. Read-only opens
  are unchanged, and opening an ordinary file for writing stays silent.

## [0.7.2] — 2026-08-15

### Security — persistence detection beyond GitHub Actions

An adversarial audit of the 0.7 attack-recognition layer found that persistence
detection was **GitHub-Actions-only**: a dependency could plant a pipeline
definition or a git hook for _any other_ provider and dephawk recorded **nothing**
(reproduced against 0.7.1 — `no monitored activity recorded`). The 2026 worms
target 18+ CI/CD platforms, so this closes the blind spot:

- **CI/CD pipeline definitions across providers** — the `ci-workflow-persistence`
  technique now also names writes to GitLab (`.gitlab-ci.yml`), Azure Pipelines,
  Travis, Bitbucket, Drone, AppVeyor, Cirrus, CircleCI (`.circleci/config.yml`),
  Buildkite, Woodpecker, and `Jenkinsfile`, plus the Gitea/Forgejo workflow
  directories and local/composite GitHub Action manifests
  (`.github/actions/*/action.yml`).
- **Git-hook persistence** (new `git-hook-persistence` technique) — writes to
  `.git/hooks/<hook>` or `.husky/<hook>` (any name git actually executes:
  `pre-commit`, `post-checkout`, `pre-push`, …). A payload here re-runs on every
  commit/checkout/push. Husky's own internals (`.husky/_/…`) and the inert
  `.sample` templates are excluded, and only dependency-origin writes are flagged.
- **Windows trailing-junk hardening** — trailing spaces/dots (which the OS
  silently drops, so `ci.yml ` opens `ci.yml`) can no longer dodge the
  `$`-anchored persistence patterns.

Wired through the one predicate the fs interceptor's persistence gate and
`detectTechnique` both consume, so each new path is reported in observe mode and
blocked deny-by-default in enforce.

## [0.7.1] — 2026-08-15

### Security — container & Kubernetes credential mounts

Coverage for the cloud-native secret stores that the **2026 self-propagating
worms** steal, confirmed against the keyv (Aug 2026) and Red Hat Cloud Services /
"Miasma" (June 2026) campaigns:

- **Kubernetes service-account token** — reads under
  `/var/run/secrets/kubernetes.io/serviceaccount/` (`token`, `ca.crt`,
  `namespace`) are now sensitive. With that token a payload queries the cluster
  API for **every secret in the namespace**; the 2026 worms do exactly this. The
  `/var/run → /run` symlink spelling is covered too.
- **Container secret mounts** — reads under `/run/secrets/` (Docker / Swarm /
  BuildKit mounted secrets, e.g. `db_password`, `npm_token`) are now sensitive.
- **AWS EKS Pod Identity endpoint** — `169.254.170.23` joins the
  cloud-instance-metadata set, so a dependency fetching pod credentials is named
  as a **cloud-metadata SSRF** technique (evasion-resistant like the rest).

## [0.7.0] — 2026-08-12

### Added — dephawk now recognises attacks, not just capabilities

A **known-attack-technique layer** that names the concrete moves of the 2025-2026
npm worms (Shai-Hulud, ChainDrop, the axios RAT) on top of the capability model.
These are the durable invariants that never change and never fire legitimately at
install time — not a rotating indicator feed. Each finding carries a one-line,
plain-English gloss so an on-call engineer knows what it means and what to check.

**Named techniques (deny-by-default in enforce, flagged as critical in observe):**

- **Cloud instance-metadata SSRF** — an outbound connection or DNS lookup to a
  cloud metadata endpoint (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`,
  `fd00:ec2::254`, `metadata.google.internal`) — the way ephemeral CI/cloud
  credentials get stolen. The match is **evasion-resistant**: decimal
  (`2852039166`), hex (`0xA9FEA9FE`), octal, mixed-radix, and IPv4-mapped-IPv6
  spellings of a metadata address are all normalised first.
- **CI-workflow persistence** — a write to `.github/workflows/*.yml`, the worm's
  literal self-persistence step (a scheduled action that re-runs the payload on
  every push). Nothing legitimate writes there from inside a dependency.
- **Registry self-replication** — spawning `npm`/`pnpm`/`yarn publish`, how a worm
  republishes itself with a stolen token.

**Behavioural exfiltration detection (observe-only):**

- **Likely credential exfiltration** — the host-agnostic, campaign-agnostic
  signature every stealer shares: the _same dependency_ reads a secret (`~/.ssh`,
  `.npmrc`, cloud creds, a secret-shaped env var) and _then_ reaches the network.
  Derived from the causal order of the attributed events already recorded — no
  timer (which would flake in CI), no host blocklist. It annotates the report with
  the exact `read → out-to` chain; it never blocks (each leaf is gated on its own),
  so it can be measured against real CI traffic before any future promotion to
  enforce.

Direction chosen with an LLM-council review: durable invariants over a rotating
OOB-host blocklist (which rots hourly and gives false confidence), and causal
attribution over a time-window correlator (which cries wolf in CI).

## [0.6.37] — 2026-08-12

### Security

- **Control characters in an attacker-chosen `detail` could spoof the report or
  poison a generated config.** A `detail` — a path, host, or command line a
  dependency picks — is interpolated into the terminal report, the drafted
  config's comments and quoted strings, and the JSONL sink. Left raw, a
  dependency could embed **ANSI escapes** to spoof or erase findings on the TTY,
  or a **newline** to smuggle a second `default:` bucket (an allow-all self-grant)
  or a `SyntaxError` into a config generated by `dephawk init`/`--draft`. Every
  event's `detail` and `reason` now pass through control-character stripping (C0
  - DEL → space) at `createEvent`, the single funnel every reporter, sink, and
    the config renderer draw from. Stripping runs **before** redaction, so a control
    character can no longer split a token to slip a secret past `redactSecrets`
    either. (The HTML report was already HTML-escaped; the JSONL sink already
    `JSON.stringify`s each event.)

## [0.6.36] — 2026-08-12

### Security

- **Two ways an `eval` worker escaped re-attach are closed.** dephawk keeps
  monitoring attached to a `worker_threads` worker by adding `--require` to its
  `execArgv` (an eval worker ignores `--import`). Two gaps let a worker run
  unmonitored:
  - the eval branch triggered only on a strict `eval === true`, so
    `new Worker(code, { eval: 1 })` — any truthy value runs the code just the
    same — took the file-worker path and got only the `--import` it ignores;
  - the "already attached?" check was a **substring** match, so an unrelated
    `--conditions=<registerPath>` execArgv entry (which embeds the path but does
    not load it) looked like monitoring was already present, and none was added.

  The reattach now triggers on any truthy `eval`, and matches the actual
  `--require`/`--import` flag (the `--flag=value` element, or the two-element
  `--flag value` form) rather than a substring of the whole argv element.

## [0.6.35] — 2026-08-12

### Security

- **`new ChildProcess().spawn(…)` launched a fully unmonitored, unrecorded
  child.** The interceptor patched the seven `child_process` module functions
  (`spawn`/`exec`/`fork` + sync), but the lower-level chokepoint the async ones
  funnel through — `ChildProcess.prototype.spawn` — was reachable directly:
  `new ChildProcess().spawn({ file, args, envPairs, … })` started a process with
  **no `process.spawn` event and no re-attach**, so the child ran with zero
  interceptors and read a real secret under `--enforce` with a deny-by-default
  policy. `ChildProcess.prototype.spawn` is now intercepted too: recorded,
  blocked when spawning is not allowed, and re-attached — its environment is an
  `envPairs` array of `KEY=value` strings rather than an `env` object, handled
  accordingly. A re-entrancy guard keeps the module functions (which call it
  internally) from reporting the same spawn twice.

## [0.6.34] — 2026-08-12

### Security

- **Two ways to defeat the stack-formatter install are closed.** dephawk installs
  its own `Error.prepareStackTrace` during a capture so a dependency's forged
  formatter cannot run. Two holes remained:
  - The formatter was installed with a plain **assignment**. A dependency that
    had redefined `Error.prepareStackTrace` as an **accessor with a no-op setter**
    swallowed that assignment silently — no throw — so dephawk believed its
    formatter was active while the dependency's forging _getter_ still ran,
    faking a first-party frame and winning application trust for **any** capability
    under `--enforce`. Reproduced reading a real secret.
  - `callerLocation()` (which the WASM interceptor uses to skip Node's own
    undici/llhttp compilation) was **never hardened at all**, so a plain forged
    `Error.prepareStackTrace` returning a `node:internal/deps/…` caller made a
    dependency's WebAssembly run with no event and no block.

  Both now share one hardened capture: the formatter is installed with
  `Object.defineProperty` (a data descriptor that **replaces** a planted
  accessor), the active value is verified to be dephawk's, and if the install
  cannot be guaranteed (a non-configurable/frozen property — the narrower,
  conspicuous residual) the capture returns an **empty** stack, so attribution
  falls to `unknown`/deny-by-default and the `node:internal/deps` skip fails
  closed. The saved property _descriptor_ is restored afterwards. Node's own
  `fetch` still compiles its parser and reaches the network.

## [0.6.33] — 2026-08-11

### Security

- **A secret hiding in an env var's value, under an innocuous name, is now
  caught.** Env sensitivity was decided purely by the variable's name, so a
  dependency could read `DATABASE_URL=postgres://user:pass@host/db` (or
  `REDIS_URL`, a var holding a PEM key, …) and lift the embedded password with no
  event — the name `DATABASE_URL` matches no secret keyword. The env interceptor
  now also inspects the value: a connection string with an embedded
  `://user:pass@`, or inline `BEGIN … PRIVATE KEY` material, makes the read
  sensitive (denied by default, and its `.value` hidden from
  `getOwnPropertyDescriptor` too). Only a boolean flag crosses into the policy
  engine — the value itself never leaves the interceptor — and cheap `includes`
  guards keep the scan off the hot path for ordinary values, so a plain
  `PUBLIC_URL=https://cdn…` (no credentials) or `NODE_ENV=production` is not
  flagged.

## [0.6.32] — 2026-08-11

### Security

- **File metadata mutations are now watched.** `chmod`/`chown`/`utimes` (and
  their `l`/sync variants) were not intercepted, so a dependency could loosen the
  permissions on `~/.ssh/id_rsa` (a read-enabler that fires no read event), mark a
  dropped payload executable, or back-date a tampered file — all unseen. They are
  now recorded as `fs.write` on the target path, denied by default for a sensitive
  or protected path. (The `f`-variants take a descriptor, not a path, and stay out
  of scope like the rest of the fd surface.)
- **`v8.queryObjects()` is now `process.memory`.** On Node ≥22 it returns every
  live instance of a constructor — the same heap-secret disclosure as a heap
  snapshot, at finer grain — and was unpatched. Now denied by default alongside
  the snapshot and diagnostic-report dumps.
- **`/private/etc/passwd` and `/private/etc/shadow`** — the macOS canonical
  spellings of `/etc/passwd`/`/etc/shadow` (`/etc` is a symlink to `/private/etc`)
  — are now sensitive too; reading the canonical form directly resolved to itself,
  so the `realpath` fallback could not map it back to the `/etc` spelling.

## [0.6.31] — 2026-08-11

### Security

- **An `eval` `//# sourceURL` laundered a dependency into "your code".** A
  dependency could define a function inside
  `eval("//# sourceURL=/app/x.js\n function steal(){…}")` and export it; every
  later call to that function produced an ordinary frame reading `/app/x.js`,
  which classified as first-party application code and was allowed
  unconditionally under `--enforce`. The forged source URL forges _both_
  `getFileName()` and `getEvalOrigin()`, so the real call site could not be
  recovered — but `isEval()` cannot be forged. `captureStack` now installs
  dephawk's own stack formatter (which also, as before, shuts out any
  `Error.prepareStackTrace` a dependency set) and marks every eval-defined frame
  with a sentinel; the attributor treats such a frame as dynamically-generated
  code and refuses it application trust, holding the call to the default
  (deny-by-default) bucket unless a real dependency frame names an owner. A
  dependency that legitimately uses `eval` is still attributed to its own module.
  Reproduced reading a real secret under a deny-by-default policy.

## [0.6.30] — 2026-08-11

### Security

- **Prototype pollution turned deny-by-default into allow-all.** The resolved
  policy stored packages and their capability buckets as ordinary object
  literals, so every runtime check (`policy.packages[pkg]`, `pkg.spawn === true`,
  `pkg.eval`, `pkg.env`, …) read through the prototype chain. A dependency that
  ran `Object.prototype[itsOwnName] = { spawn: true, native: true, … }` — or even
  just `Object.prototype.spawn = true` — made the package lookup inherit an
  attacker-shaped allow-all bucket, or a bucket that simply omitted a capability
  inherit `true` for it. Reproduced: a dependency spawned a process under
  `--enforce` with a deny-by-default policy after one line of pollution. Every
  stored policy object (the packages map and each `net`/`fs`/capability bucket) is
  now built with a **null prototype**, so no capability read can consult
  `Object.prototype`; a config key literally named `__proto__` is skipped.

## [0.6.29] — 2026-08-11

### Security

- **A `Uint8Array` path argument bypassed the entire filesystem interceptor.**
  Node accepts any `Uint8Array` as a path, not only a `Buffer` — but the path
  decoder recognised only strings, `file:` URLs, and `Buffer`s. A plain
  `fs.readFileSync(new TextEncoder().encode('/etc/passwd'))` therefore resolved to
  nothing, so `check()` never ran: no sensitivity test, no protected-path test, no
  persistence test, no symlink `realpath` fallback — every `fs.read`/`fs.write`
  target (secrets, the audit log, into-package writes, shell-rc persistence) was
  readable and writable with **no event and no block**, on every platform, while
  the string form was blocked. Reproduced reading a real file under `--enforce`
  with a deny-by-default policy. The decoder now accepts any `Uint8Array` (via
  Node's own cross-realm `util.types.isUint8Array`), decoding it the way Node
  does.

## [0.6.28] — 2026-08-11

### Security

- **`vm.SourceTextModule` ran compiled code past the `code.eval` gate.** With
  `--experimental-vm-modules`, `new vm.SourceTextModule(src)` compiles a source
  string and `.evaluate()` runs it — entirely outside the `vm.Script` surface
  dephawk gates, so a dependency with `eval: false` could execute dynamically
  compiled code. Reproduced running code under `--enforce` with `eval: false`.
  The `SourceTextModule` and `SyntheticModule` constructors are now gated as
  `code.eval`, denied by default and allowlisted with `eval: true` like every
  other `vm` entry. (Only present when the experimental flag is set; a no-op
  otherwise.)

## [0.6.27] — 2026-08-11

### Security

- **`process.exit()` silenced the standalone observe-mode report.** Running
  dephawk as `node --import dephawk/register app.js` drained its report on
  `beforeExit` — which Node skips when the program ends via `process.exit()` or a
  hard crash. In observe mode the report is the _only_ signal (calls are recorded,
  not blocked), so a dependency could read a secret and then `process.exit(0)` to
  make the whole report vanish, with nothing printed. The console report — the
  primary signal — is now also rendered from a synchronous `exit` handler, which
  fires in those cases, so a dependency's `process.exit()` can no longer erase it.
  (The HTML file needs async I/O and stays best-effort; `guard` mode was never
  affected — it streams every event to the sink as it happens.)

## [0.6.26] — 2026-08-11

### Security

- **Broadened secret coverage (found by the audit).**
  - `/proc/<pid>/task/<tid>/environ` — the per-thread form of the environment
    file — now counts, not only `/proc/<pid>/environ`; the single-segment rule
    let a thread-directory path leak the whole environment through the covered
    `readFileSync`.
  - `/proc/<pid>/mem`, `/maps`, and `/pagemap` are now sensitive — reading them
    dumps the process address space (every in-memory secret). The read goes
    through a patched `open`, so flagging the path is enough.
  - New credential files: `.pgpass` (Postgres), `.vault-token` (HashiCorp Vault),
    and `~/.terraform.d/` incl. `credentials.tfrc.json` (Terraform Cloud).
  - `MYSQL_PWD` (and other `*_PWD` names) are now recognised as secret env vars,
    with a delimited rule so the working-directory variables `PWD` and `OLDPWD`
    are not flagged.

## [0.6.25] — 2026-08-11

### Security

- **The config and baseline could be overwritten through their canonical path
  alias.** dephawk protects `dephawk.config.js` and the behaviour baseline from
  being written by monitored code — rewriting the config grants a dependency
  anything on the next run, rewriting the baseline hides new behaviour from
  `--replay --fail-on new`. But those two paths were only `path.resolve`d, not
  canonicalised (unlike the guard sink, fixed in 0.6.23). On a symlinked location
  — macOS `$TMPDIR`/`/tmp` resolving to `/private/…` — a dependency could write
  the same file through its **canonical** name: the lexical tamper check compared
  against the non-canonical spelling and missed it, and the interceptor's
  `realpath` fallback then saw an already-canonical path resolve to itself and
  let it pass with no event. Reproduced overwriting the config with an allow-all
  policy under `--enforce`. Both spellings of every protected path (sink, config,
  baseline) are now refused: `collectProtectedPaths` records each path as given
  and its canonical form, so a write via either name matches, and a symlink alias
  still resolves into the canonical one.

## [0.6.24] — 2026-08-11

### Security

- **`import()` of a `data:` URL laundered a dependency's actions into "your
  code" — a full deny-by-default bypass.** The attributor decides a stack frame
  is application code when its location "looks like a source file", and that test
  counted any location containing `/`. A `data:text/javascript,…` frame satisfied
  it because of the `/` in the MIME type, so a dependency could
  `import('data:text/javascript,<payload>')` and, from a `setTimeout` inside the
  data module (so no importer frame is left on the stack), read `/etc/passwd`,
  the environment, or open a socket — every call credited to `(your code)` and
  **allowed under `--enforce`**, with the dependency never named. Reproduced
  end-to-end reading a real secret against a deny-by-default policy. The data
  body, being attacker-controlled text, could also contain the literal
  `node_modules/<pkg>/` to forge a specific package.

  Attribution now treats any frame whose location is a URL with a scheme other
  than `file:` (`data:`, `blob:`, `http:`, …) as internal — nobody accountable —
  so the call is evaluated against the default (deny-by-default) bucket instead
  of trusted. Checked before the `node_modules` match, so a forged body cannot
  impersonate a package. Real on-disk modules (`file:` URLs, plain paths, Windows
  `C:\` drives) are unaffected.

## [0.6.23] — 2026-08-11

### Security

- **The audit log could be blinded through a link alias (`dephawk guard`).**
  dephawk refuses writes to its own shared event sink, but the check is by path,
  and a link is a second path to the same bytes. A dependency could
  `link(sink, alias)` and then `writeFileSync(alias, '')` to truncate the log —
  erasing every capability its neighbours had already recorded — because
  `realpath(alias)` is the alias itself, not the sink, so nothing matched it to
  the protected path. A symlink did the same by a different route: the resolved
  target was tested against the sensitivity rules but not against the protected
  paths.

  Three fixes close it: the source of a hard link now counts as a **write** (it
  is a read/write handle to the inode), so aliasing the sink is refused at
  creation; the `realpath` fallback now judges the resolved target against the
  protected paths too, so a symlink alias is caught on write; and the sink path
  is canonicalised when created, so `tmpdir()` being a symlink on macOS
  (`/var` → `/private/var`) can no longer defeat the comparison. The audit log
  stays intact under `--enforce`, verified end-to-end.

## [0.6.22] — 2026-08-10

### Security

- **Writing a shell startup file for persistence went unseen.** A dependency
  could append a line to `~/.bashrc`, `~/.zshrc`, `~/.profile` (or any common
  shell rc/profile) during an install or build and run its payload on every shell
  the developer opened afterwards — persistence that outlives the build. The path
  is neither a secret to read nor inside another package, so nothing flagged it.
  Writing a shell startup file is now treated as a sensitive `fs.write` (append,
  copy, hard link, and symlink destinations all count), denied by default and
  allowlistable per package with an `fs.write` entry for a framework installer
  that legitimately edits one. Reading a shell rc is deliberately left alone —
  persistence is a write-side concern, so there are no new false positives on the
  many tools that read these files.

## [0.6.21] — 2026-08-10

### Security

- **A hard link smuggled a sensitive file past the read rules.**
  `fs.linkSync('~/.ssh/id_rsa', 'notes.txt')` then `readFileSync('notes.txt')`
  read the key with no event recorded, in enforce mode with a deny-by-default
  policy. Symlinks are caught because the interceptor resolves a mundane-looking
  path with `realpath` before judging it — but a hard link is a _co-equal
  directory entry_ for the same bytes, so `realpath('notes.txt')` is `notes.txt`,
  not the key, and nothing downstream flags the read. `link`/`linkSync` (and the
  `fs.promises` form) are now covered like `copyFile`: the source counts as an
  `fs.read` (the caller gains read access to that content) and the destination as
  an `fs.write` (so linking _into_ another package's directory is refused too).
  The alias is now caught the moment it is made, before the invisible read.

- **A symlink could be planted at a sensitive path unseen.** `fs.symlink`/
  `symlinkSync` were not covered, so
  `symlink('/tmp/attacker-key', '~/.ssh/authorized_keys')` — an SSH backdoor, or
  a payload dropped into another package — wrote nothing dephawk could see. The
  destination of a symlink is now judged as an `fs.write` (sensitive-path and
  into-package rules both apply). The target is deliberately _not_ treated as a
  read: a link only points at it, and reading _through_ the link is already
  caught by the read-time `realpath` resolution.

## [0.6.20] — 2026-08-10

### Fixed

- **The env Proxy exposed the wrong prototype, letting a dependency detect it.**
  The decoy target introduced in 0.6.18 is a plain object, so
  `Object.getPrototypeOf(process.env)` returned `Object.prototype` instead of the
  distinct prototype an unwrapped `process.env` has. Beyond the fidelity gap, a
  dependency could test the prototype to notice it was being monitored and go
  dormant — trivial evasion. The Proxy now forwards `getPrototypeOf` and
  `setPrototypeOf` to the real environment, so the prototype is identical to an
  unwrapped `process.env`. (Property access was never affected; the `get` trap
  already resolved the real prototype chain.)

## [0.6.19] — 2026-08-10

### Fixed

- **A dependency could freeze `process.env` into breaking the host app.** The
  env-inspect fix in 0.6.18 wraps the env Proxy over an empty decoy target. If a
  dependency made that decoy non-extensible — `Object.preventExtensions(process.env)`
  or `Object.freeze(process.env)` — the `ownKeys` trap, which returns the real
  environment's variable names (none of which exist on the empty decoy), then
  violated a Proxy invariant and threw `TypeError` on every `Object.keys(process.env)`,
  spread, and `console.log(process.env)` afterwards: a denial of service on the
  program dephawk is protecting. The Proxy now forwards `preventExtensions` to the
  real `process.env`, which refuses it exactly as an unwrapped `process.env` does,
  so the decoy can never be sealed and enumeration keeps working.

## [0.6.18] — 2026-08-10

### Security

- **`util.inspect(process.env)` dumped every secret past the env Proxy.** The env
  interceptor mediates `process.env` through a Proxy, but `util.inspect` — and so
  `console.log(process.env)`, `console.dir`, and every logger that formats an
  object — reads no trap at all: V8 unwraps a Proxy straight to its _target_ via
  the internal `getProxyDetails` and formats the target's own values directly.
  With the real environment as the target, one `console.log(process.env)` handed
  a dependency every variable, secrets included, and dephawk recorded nothing and
  denied nothing.

  The Proxy now sits over an empty _decoy_ target and every trap forwards to the
  real environment, so an unwrap finds no values to print. A `util.inspect.custom`
  hook on the decoy judges the dump: exposing the whole environment at once is the
  same threat as `process.report.getReport()`, so it is recorded as
  `process.memory` and, for a dependency without `memory: true`, replaced by a
  placeholder. Your own code — and a dependency you have allowed — still see the
  real output, so `console.log(process.env)` keeps working when you run it. The
  hook never throws (it runs inside object formatting, where a throw would break
  every `console.log` in the process); a denied dump is hidden, not fatal.

## [0.6.17] — 2026-08-10

### Security

- **Hijacking the module loader ran code as another package.** A dependency that
  reassigned `Module.prototype._compile` (or `Module._load`,
  `Module._resolveFilename`, a `require.extensions` handler) could prepend code
  to the source of every module loaded afterwards, so the injected code ran
  inside — and was attributed to — an innocent, allowlisted package and borrowed
  its permissions. Reproduced: a dependency injected a `readFileSync` into an
  allowlisted package via `_compile` and read a secret it had no rule for, under
  `--enforce` with a deny-by-default policy. The ES-module equivalent,
  `module.register(hook)` (and `registerHooks`), did the same for ESM.

  This cannot be caught in the attributor — the injected code genuinely runs in
  the victim's module — so the _act of hooking the loader_ is now recorded as
  `code.eval` and denied by default. Legitimate transpiler hooks (`ts-node`,
  `@babel/register`, `tsx`) are real code execution and are allowlisted the same
  way any `vm` user is, with `eval: true`.

  Closing the ESM side also required not building the `node:module` ESM facade
  early: `support.ts` now obtains `createRequire` through
  `process.getBuiltinModule` instead of `import`, so a dependency's
  `import { register } from 'node:module'` gets dephawk's patched `register`, not
  the original. (Same facade-snapshot class as the 0.6.13 fix.)

## [0.6.16] — 2026-08-10

### Security

- **Dumping process memory leaked secrets past every interceptor.** Two moves
  bypassed the filesystem and `process.env` surfaces entirely:
  `process.report.getReport()` returns Node's diagnostic report — including an
  `environmentVariables` map of _every_ environment variable — as a plain
  object, no file needed; and `v8.writeHeapSnapshot()` / `getHeapSnapshot()`
  serialise the heap, which holds every decrypted string, token and key. Both
  read a real secret under `--enforce` with a deny-by-default policy, invisible
  in the report. They are now a new **`process.memory`** capability, denied by
  default and allowlisted per package with `memory: true` — covering
  `process.report.getReport`/`writeReport` and `v8.writeHeapSnapshot`/
  `getHeapSnapshot`.

## [0.6.15] — 2026-08-10

### Security

- **`node:sqlite` read files past the filesystem interceptor.** A dependency
  could `new DatabaseSync('…/Login Data')` and `SELECT` the passwords straight
  out of Chrome's saved-password database — or any sensitive SQLite file — with
  nothing recorded and nothing blocked, even under `--enforce`. `node:sqlite`
  (Node 22.5+) opens the file through its own C++ binding, never through `fs`.
  This is exactly what the 2025-26 browser-credential stealers do, and dephawk
  already treated those paths as sensitive — it just could not see this door.
  Opening a database at a sensitive path is now recorded as `fs.read`, gated by
  the same sensitivity rules and `fs.read` allowlist, including the
  `{ open: false }` + `.open()` form; loading a SQLite extension (native code)
  is recorded as `process.native`. In-memory and mundane databases are ignored,
  and the interceptor installs nothing where `node:sqlite` is unavailable, with
  its experimental warning suppressed so a project that never touches SQLite
  does not print it.

## [0.6.14] — 2026-08-10

### Security

- **The ESM named-import fix missed `node:fs/promises`.** 0.6.13 stopped a
  dependency reading a secret with `import { readFileSync } from 'node:fs'`, but
  `import { readFile } from 'node:fs/promises'` still slipped through — reproduced
  reading a real secret under `--enforce`. `node:fs/promises` is a _separate_
  module specifier with its own ESM facade, and two of dephawk's own reporters
  (`html-reporter`, `sarif-reporter`) imported `{ mkdir, writeFile }` from it,
  building that facade with the original functions before the patch. They now
  take those through `require` (`loadBuiltin`) like everything else, so nothing
  in dephawk's own graph builds a built-in facade ahead of patching. Verified
  `node:dns/promises` was already covered, and the HTML/SARIF reports still write.

## [0.6.13] — 2026-08-10

### Security

- **An ESM dependency slipped past every interceptor with named imports.**
  `import { readFileSync } from 'node:fs'` gave a dependency the _original_
  function, not dephawk's patched one — so an ESM package read a secret, spawned
  a process, resolved a host or ran `vm` code with nothing recorded and nothing
  blocked, even under `--enforce` with a deny-by-default policy. This hit nearly
  every capability (`fs`, `net`, `dns`, `child_process`, `vm`, `worker_threads`,
  `inspector`, listeners), and ESM named imports are idiomatic, so it was the
  widest bypass found.

  The cause is how Node builds a built-in's ESM facade: its named exports are
  bound to the functions that exist the moment the facade is first created — a
  snapshot. dephawk imported the built-ins (`import fs from 'node:fs'`), which
  created that facade with the _original_ functions before it patched them.
  Every interceptor now acquires its built-in through `require` instead, which
  does not create the facade, so the facade is built later — by the application
  or a dependency's first `import` — and snapshots the functions dephawk has
  already replaced. Confirmed across fs/net/dns/spawn/vm, and `fetch` and normal
  ESM apps are unaffected.

## [0.6.12] — 2026-08-10

### Security

- **An `eval: true` worker ran unmonitored.** `new Worker(code, { eval: true })`
  escaped monitoring entirely — its reads were neither recorded nor blocked,
  even under `--enforce` with a deny-by-default policy — because such a worker
  does **not** honour `--import` in `execArgv` (verified on Node 20 and 22), and
  with no `execArgv` it inherits `process.execArgv`, whose `--import` is equally
  useless to it. The 0.4.3 worker fix, which re-attaches `--import`, had no
  effect on them. dephawk now re-attaches monitoring to an eval worker with
  `--require` instead, which it does honour, seeding from the caller's or the
  parent's `execArgv` so other flags survive. File-based workers are unchanged —
  `--import` works for them and this is verified in both directions.

  Along the way this corrected a wrong belief in the code's own comments: worker
  threads do **not** re-apply an inherited `NODE_OPTIONS` (they are threads, not
  new processes), so worker monitoring rests entirely on `execArgv`.

## [0.6.11] — 2026-08-10

### Security

- **The behaviour baseline is now protected from the program it monitors.**
  `--replay` reads `.dephawk/baseline.json` back after the run to decide
  `--fail-on new`, so a dependency that overwrote it mid-run — adding the very
  host or path it had just started touching — hid its own change from the diff.
  Reproduced: a dependency resolved a new host, rewrote the baseline to include
  it, and the gate passed (exit 0). The resolved baseline path now travels to
  the whole process tree and writing it is refused for every origin in both
  modes, exactly like the config file and the guard sink. `--record` writes the
  baseline from the un-monitored parent after the run, so recording is
  unaffected.

  The report (`.dephawk/report.html`) and the SARIF file need no such
  protection: the parent writes them from the authoritative event stream after
  the run, overwriting whatever a dependency might have left, so poisoning them
  achieves nothing. Only an artifact that is _read back_ to make a decision — the
  baseline — was exploitable, and it is the last of them.

## [0.6.10] — 2026-08-10

### Security

- **The config file is now protected from the program it monitors.** A
  dependency could overwrite `dephawk.config.js` on disk — it was not among
  dephawk's protected paths — granting itself whatever it liked on the _next_
  run. The CLI now passes the resolved config path to the whole process tree, and
  writing it is refused for every origin in both modes, exactly like the guard
  sink. `dephawk init` is unaffected: it writes the config from the un-monitored
  parent, after the observed run has exited, and never marks it protected. Closes
  the known issue noted in 0.6.9.

  (A relative `--config path` is now resolved to an absolute path before it
  travels, so protection matches the absolute paths the interceptor sees.)

## [0.6.9] — 2026-08-10

Attacks on dephawk's own control plane, not on a capability: if you can stop the
report or run a child out of enforce, no capability bypass is needed. Both
reproduced against the real CLI before being closed.

### Security

- **Removing the exit listeners blinded the whole report.** The aggregated
  `run`/`guard` report was produced from a `process.on('exit')` flush that
  buffered every event until the end. A dependency that read a secret and then
  called `process.removeAllListeners('exit')` erased all of it: the run exited 0
  with "no monitored activity recorded", defeating the `--fail-on` gate along
  with it. Events are now streamed to the shared sink the instant each call is
  decided (`JsonlSink`), so the record is on disk before the code that produced
  it returns — tearing down the exit handler loses nothing the parent has not
  already read.

- **A dependency could spawn a child out of enforce.** `DEPHAWK_MODE` was
  applied on top of the pinned policy every time it was resolved, including in
  children, and only the policy JSON was re-attached to spawned processes — not
  the mode. So a dependency that spawned a child with `DEPHAWK_MODE=observe` in
  its environment downgraded that child out of enforce and ran its
  blocked-by-default calls freely. On the `--import` path `DEPHAWK_MODE` may now
  only _tighten_ the pinned mode (observe → enforce), never loosen it; the CLI's
  own `--observe` flag still loosens where it is meant to, at the top level
  before the policy is pinned.

### Known issues

- A dependency can still **overwrite the config file** (`dephawk.config.js`) on
  disk, poisoning the _next_ run — the file is not among dephawk's protected
  paths. It does not affect the run in progress (the policy is resolved once at
  startup). Tracked for a follow-up.

## [0.6.8] — 2026-08-10

### Security

- **`vm` could pin a call on another package by naming the script.**
  `runInThisContext(code, { filename: '…/node_modules/innocent/index.js' })`
  makes V8 stamp that name onto every frame the compiled code produces, so the
  frames are shaped exactly like that package's real ones. The `//# sourceURL`
  forgery closed in 0.6.4 is recognisable by its `eval` marker; this one is not,
  and could not be caught by reading the stack more carefully. It handed the
  call — and the allowlist — to an innocent package, and poisoned the report, so
  `dephawk init` would then draft that package a permission it never asked for.

  What _is_ knowable is which names were handed to `vm`, so they are recorded as
  they are used and no frame sitting at one of them is credited to a package.
  Blame falls through to the next real frame, which for code a dependency
  compiled and ran is that dependency. Only the exact name given to `vm` is
  distrusted, so the rest of that package's real files are unaffected. The
  `vm.Script` constructor is covered too, since the run methods never see the
  option it was built with.

  A first attempt scoped this to the duration of the `vm` call and was wrong:
  `runInThisContext` can **return a closure** that runs later, carrying the
  forged filename in its frames long after any such scope has ended. A name once
  used to disguise code stays untrustworthy for the life of the process.

  This was the last of the five bypasses found on 2026-08-10; all are now closed.

## [0.6.7] — 2026-08-10

### Security

- **A symlink no longer hides a sensitive path.** Paths were matched as written,
  and `path.resolve` does not follow links, so `readFileSync('notes.txt')` where
  that name pointed at `~/.ssh/id_rsa` read the key with **no event recorded at
  all** — invisible even under `--enforce` with a deny-by-default policy. A path
  that looks mundane is now resolved and judged by what it actually points at.
  Writes are covered too: when the file does not exist yet the parent is
  resolved instead, so creating `assets/authorized_keys` inside a directory that
  links to `~/.ssh` is caught.

  The reported detail stays the **real** path, and stays a bare path: the policy
  engine matches `detail` against the sensitivity rules and the per-package
  allowlists, so annotating it would have broken allowlisting and, worse, made
  the sensitivity test miss.

  0.6.4 deferred this on the grounds that resolving every path would cost ~16 µs
  a call. That estimate was right about the price and wrong about the quantity:
  Node resolves modules through internal bindings rather than the public `fs`
  API, so this interceptor sees **hundreds** of calls where the syscall count is
  millions — measured at 637 for a real `npm ci` and 96 for a `tsup` build. The
  resolution only runs for paths that already look mundane, and `guard npm ci`
  is unchanged at ~1.3 s. Assuming the cost instead of measuring it left a
  critical hole open for three releases.

## [0.6.6] — 2026-08-10

### Fixed

- **`dephawk guard npm ci` now actually runs npm.** It never had. npm exited 1
  in silence under dephawk — no install, no output, not even its own debug log —
  so the command the README leads with was a no-op in every release from 0.4.3
  to 0.6.5, and reported a clean install of nothing.

  The cause was one line of spec behaviour. Assigning to a property that already
  exists on a Proxy re-enters as `[[DefineOwnProperty]]` on the receiver with a
  **value-only** descriptor, and Node's `process.env` refuses partial
  descriptors, throwing `'process.env' only accepts a configurable, writable,
and enumerable data descriptor`. npm sets `env.HOME` while loading its config,
  that threw out of `Config.load`, and npm's exit handler swallowed it. Creating
  a _new_ variable was fine — it builds a full descriptor — which is why nothing
  ever looked wrong in ordinary use. The env Proxy now carries a `set` trap that
  writes straight to the real environment.

  With npm running, the 0.6.5 `node_modules` write rule can finally be measured
  against a real install: `npm ci` produced an 8 KB report with no write noise
  at all, and the events it did record (npm reading `.npmrc`, resolving and
  fetching from the registry) are attributed to the npm packages that made them.

- **The suite now runs a real package manager.** Every other test drives
  dephawk with a `node` script we wrote, and the CI action job uses
  `node --version` — which is exactly why a total failure to run npm went
  unnoticed for five releases. `test/e2e/package-manager.e2e.test.ts` runs
  `npm --version` under the CLI, and fails without this fix.

## [0.6.5] — 2026-08-10

### Security

- **A dependency could take over another package by writing into its
  directory.** Attribution names the first `node_modules/<name>` frame on the
  stack, so a payload written to `node_modules/innocent/.cache.js` and then
  `require`d genuinely runs _as_ `innocent` and inherits whatever the policy
  grants it. Reproduced under `--enforce` with a deny-by-default policy: the
  write was not recorded at all (a `node_modules` path is not sensitive), the
  secret came back, and the report named `innocent` while the attacker appeared
  nowhere. It is persistent — the planted file survives until the next install.

  Nothing about it is forgery, which is why it could not be fixed in the
  attributor: the code really is in that directory. The write is the moment to
  catch it, so writes into an installed package's directory are now reported
  whatever the filename looks like, and refused when the writer is a _different_
  package. A package writing inside its own directory (caches, compiled output,
  downloaded binaries) is untouched, and so is the application — `patch-package`,
  monorepo linkers and build steps keep working.

  Cost: writes into `node_modules` now capture a stack, ~3 µs each. A synthetic
  5 000-file run took 827 ms and produced a 1.9 MB report, so a tool that
  rewrites a whole dependency tree under `dephawk run` will make a large report.

### Known issues

- **`dephawk guard npm ci` did nothing** — npm exited silently under the
  `process.env` Proxy. Diagnosed and fixed in 0.6.6; the entry above is kept as
  written at the time.

## [0.6.4] — 2026-08-10

Two more ways to lie about who made a call, both reproduced against `--enforce`
with a deny-by-default policy before being closed. 0.6.0 stopped a dependency
forging its _own_ innocence; these two let it hand the blame to someone else.

### Security

- **`Error.captureStackTrace` could be hijacked.** 0.6.0 hardened
  `Error.prepareStackTrace` and `Error.stackTraceLimit` during a capture but not
  the function doing the capturing. Replacing it with one that writes a frame
  naming an application file made the call read as _your_ code — which policy
  allows unconditionally — and a real secret came back under a deny-by-default
  `--enforce` policy. dephawk now takes its own reference to `Error` and
  `Error.captureStackTrace` at load, before any dependency has run, and uses
  those; the `prepareStackTrace`/`stackTraceLimit` overrides are set on that
  captured constructor too, so swapping the global out moves nothing.
- **An `eval` frame could pin a call on another package.** `eval` and
  `new Function` are language intrinsics that cannot be patched, and a
  `//# sourceURL=…` comment inside evaluated source replaces that frame's
  location wholesale. Evaluating
  `//# sourceURL=…/node_modules/innocent/index.js` attributed the call to
  `innocent` — which then **lent it that package's allowlist**, so the read was
  permitted, and the report named the wrong dependency to remove. Such a frame
  is no longer trusted for attribution, so the blame falls through to the
  package that actually called `eval`.

  V8's other eval form — `at eval (eval at run (/pkg/i.js:3:9), …)` — keeps
  V8's own record of where the eval came from, so that path is still attributed
  exactly as before; only a self-declared `sourceURL` location is discarded.

### Known, not yet fixed

- A **symlink** at a mundane path pointing to a secret is still read with no
  event recorded. Fixed in 0.6.7, once the cost was measured rather than
  assumed; the reasoning as written at the time is kept above.

## [0.6.3] — 2026-08-10

### Fixed

- **A floating major tag would have jumped across the 1.0 boundary.** The action
  pins dephawk from its own reference, but only a full `vX.Y.Z` tag was
  recognised — anything else, `@v0` included, resolved to `latest`. Since 0.6.2
  the README recommends `@v0`, so the day 1.0 shipped every workflow using it
  would have silently moved to 1.x, across exactly the bump where this action's
  inputs may change. A reference is now turned into the npm range that means the
  same thing: `@v1.2.3` → `1.2.3`, `@v1.2` → newest `1.2.x`, `@v1` → newest
  `1.x`. Branches and SHAs still fall back to `latest`, having nothing to pin to.

  The version derivation had no test at all — CI exercises the action through
  the `bin` input, which skips that branch entirely. It now has one
  (`test/e2e/action-version.e2e.test.ts`) that runs the real `action/run.sh`
  against a stub `npx` and asserts the resolved spec; it fails without this fix.

## [0.6.2] — 2026-08-10

Documentation only — no behaviour changes.

### Fixed

- **The CI examples told you to pin a version from before the 0.6.0 security
  fixes.** They still read `uses: KirtashDev/dephawk@v0.4.3`, and because the
  action runs the dephawk release its own tag names, copying them pinned the
  tool to 0.4.3 — keeping every bypass that 0.6.0 closed. They now use the
  floating **`v0`** tag, which moves to each release, and the surrounding text
  explains when an exact pin is the right choice instead.

### Changed

- `CONTRIBUTING.md` documents how work lands on `main`: trunk-based with
  short-lived `feat/`/`fix/`/`docs/` branches, squash-merged, rather than
  GitFlow — which exists to coordinate several supported versions and several
  people, and this project has one of each. It also records that `main`'s
  protection now applies to the maintainer, that `format:check` is a separate
  gate from `lint`, and that `v0` has to be moved by hand after a release.

## [0.6.1] — 2026-08-10

Housekeeping only — no behaviour changes.

### Added

- **`SECURITY.md`,** and private vulnerability reporting enabled on the
  repository. A tool that tells you to distrust your dependencies needs a way to
  be told it is wrong, and a public issue is the worst place for that. It states
  what counts as a vulnerability here (a dependency doing something sensitive
  that dephawk fails to record or block under `--enforce`), and what is a
  documented limitation rather than a bug (native code, `eval`, bindings
  captured before install).
- A **funding link** (`funding` in `package.json`, plus a Sponsor button via
  `.github/FUNDING.yml`). dephawk is free, MIT-licensed and has no paid tier —
  that does not change.

### Changed

- README and `CONTRIBUTING.md` now say plainly that this is a one-person
  project, so response times read as best-effort rather than as neglect. Issues,
  security reports and attack samples are still welcome.
- The contributing notes no longer describe the GitHub Marketplace as a pending
  release step: it is deliberately unused, because listing there means accepting
  an indemnity for data disclosure caused by the product, and
  `uses: KirtashDev/dephawk@v0.6.0` works without it.

## [0.6.0] — 2026-08-10

Eight escape hatches closed, each reproduced end to end against `--enforce` with
a deny-by-default policy before it was covered — a fake dependency read a real
secret or ran code with an empty report, then couldn't.

### Security

- **Attribution could be forged (the worst of the set).** A dependency that set
  its own `Error.prepareStackTrace` returning a stack string with a fake
  application frame made _every_ laundered call read as the user's own code and
  get allowed unconditionally — reproduced reading `/etc/passwd` under enforce
  with a deny-by-default policy, invisible in the report. `stackTraceLimit = 0`
  was a weaker variant that blinded the capture. dephawk now forces V8's default
  stack formatter and a generous frame budget for the duration of each capture,
  then restores the dependency's values, so the forgery is ignored while the
  app's own error handling (source maps, monitors) is untouched. Reads are now
  blocked _and_ attributed to the real package.
- **A secret could be lifted out of `process.env` through a descriptor.**
  `Object.getOwnPropertyDescriptor(process.env, 'AWS_SECRET_ACCESS_KEY').value`
  reads the value without ever triggering the `get` trap the env Proxy relied
  on. The Proxy now also traps `getOwnPropertyDescriptor`, handing back an
  accessor descriptor for a sensitive variable: enumerating names
  (`Object.keys`, `for…in`) still reports nothing, but pulling the value out
  funnels through the same report/deny path as a plain read.

- **Raw sockets to an IP were invisible.** Only the module-level
  `net.connect`/`net.createConnection`/`tls.connect` were patched, so
  `new net.Socket().connect(port, '93.184.216.34')` — a plain socket straight to
  a hardcoded C2 IP — reached the network with nothing in the report (a
  _hostname_ was caught by DNS in passing; a bare IP was not). Now patched at the
  one chokepoint they all funnel through, `net.Socket.prototype.connect`, which
  covers the module functions, TLS, and `http2` (proper `host:port` detail) as
  well as the raw case.
- **`fs.openAsBlob` read files uncovered.** `openAsBlob('~/.ssh/id_rsa')` returns
  a Blob whose `.text()`/`.stream()` reads the file without calling any named
  read member — it was not in the intercepted set. Now recorded as `fs.read`.

- **`process.binding` bypassed everything.** `process.binding('fs').readFileUtf8`
  (or `'spawn_sync'`, `'tcp_wrap'`, `'cares_wrap'`) hands back Node's raw
  internal C++ bindings, which never touch the `node:*` modules the other
  interceptors patch — one line read any file with nothing in the report. Now
  intercepted (with `process._linkedBinding`) as `process.native`: the same
  raw-runtime-power category as a native addon, default-deny.
- **`node:inspector` was an open debugger backdoor.** A `new inspector.Session()`
  driving `Runtime.evaluate` runs arbitrary code in the process, and
  `inspector.open(port)` exposes a WebSocket for full remote control. Now
  recorded as `code.eval` (default-deny) — nothing legitimate opens a debugger.
- **Inbound listeners were invisible.** The network interceptors watched egress;
  `net.createServer().listen(0)` / `http…listen()` bound a backdoor port and
  produced "no monitored activity recorded". A new **`net.listen`** capability
  covers `net`/`http`/`http2` servers (one patch on `net.Server.prototype.listen`)
  and `dgram.bind`, allowlisted per package with `net: { listen: true }`.
- **WebAssembly ran staged payloads uncovered.** `WebAssembly.instantiate`
  (and the sync `new WebAssembly.Module`/`Instance` path) executes a byte blob
  outside the JS surface, like `vm` one format over. Now recorded as `code.eval`.
  Node's own bundled WASM (undici's `llhttp`, compiled on first `fetch`) is
  recognised as runtime plumbing by its immediate caller and left alone, so the
  coverage does not break `fetch` or invent a finding for the runtime.

### Added

- **Browser credential stores are now sensitive**, driven by the npm stealer
  campaigns of 2025-26 (NodeCordRAT, TrapDoor, the dYdX/Polymarket drainers),
  which target the browser more than `~/.ssh`. Covered by their distinctive file
  names — so a read is caught whatever the OS or profile: Chromium
  (Chrome/Brave/Edge/Electron) `Login Data`, `Local State`, `Web Data`; Firefox
  `logins.json`, `key4.db`, `cookies.sqlite`; plus the browser profile
  directories themselves, so listing one is caught as recon. (MetaMask and other
  extension vaults were already covered under `Local Extension Settings`.)
- Watching a sensitive path (`fs.watch`/`fs.watchFile` on `~/.aws`, `.env`, …)
  is now recorded as `fs.read` — a recon channel that never calls a read member.

### Fixed

- **`server.listen(port, host)` invented a DNS finding.** Node resolves the bind
  address on the way through `listen`, so opening a server reported a
  `net.resolve` against the caller for a lookup it never made. The listen
  interceptor now runs Node's implementation behind the runtime-internals guard,
  and the DNS interceptor honours it — the same treatment `child_process`
  already had for the `process.env` copy it makes internally.

## [0.5.0] — 2026-08-03

Dependency changes become reviewable: dephawk can now say what a package started
doing, not only whether it was allowed to.

### Added

- **`--record <path>` / `--replay <path>`** — a behavioural baseline for
  dependency changes. A policy answers "is this permitted?"; a baseline answers
  "is this _new_?", which is the question a dependency bump actually raises. A
  package that used to resolve one host and now resolves two trips the diff even
  where policy allows both. The file is canonicalised (project root to `.`, home
  to `~`, no counts or timestamps) so it can be committed like a lockfile and
  still match on another machine, and an unreadable baseline is an error rather
  than a silent "no change". `--fail-on new` gates on it, reusing the existing
  mechanism instead of adding a second way to fail a build.

## [0.4.3] — 2026-08-03

Two holes found by attacking dephawk rather than reading it. Both reproduced
first, both closed with a regression test that fails without the fix.

### Security

- **`fs.cp` copied a whole secret directory, invisibly.** One call —
  `fs.cpSync('~/.ssh', '/tmp/loot', { recursive: true })` — took the entire
  directory while the report said "nothing sensitive touched", **in enforce
  mode**. `copyFile`/`copyFileSync` were patched; `cp`/`cpSync`, their recursive
  successors, were not, and `cp` does not route through `copyFile`, so patching
  that one was never enough. Now covered on both arguments (read the source,
  write the destination) across the sync, callback and `fs.promises` surfaces.
  `glob`/`globSync` are covered too — `glob('~/.ssh/*')` is `readdir` with a
  filter — including every pattern in a list, since a list whose entries were
  never resolved would have been a free pass of its own.
- **A worker thread could decline monitoring.** `new Worker(f, { execArgv: [] })`
  ran completely unmonitored on the `node --import dephawk/register` path: the
  worker was recorded as a spawn, and everything it then did — reading
  `~/.ssh/id_rsa` included — was invisible. `{ env: {} }` did the same by
  dropping `NODE_OPTIONS`. Both are now put back, with the same
  restore-don't-refuse reasoning as
  [ADR 0006](docs/adr/0006-re-attaching-monitoring-to-children.md) and the same
  note on the report line (`[dephawk re-attached: execArgv]`). The CLI was never
  affected — there `--import` travels in `NODE_OPTIONS`, which a worker inherits
  whatever it does to `execArgv`.

### Fixed

- The report no longer tells you to enforce when you already are. "Run in enforce
  mode to block these" was printed whenever nothing had been blocked, reading the
  count instead of the mode — so an enforce run where policy happened to permit
  everything advised itself.
- **Your own code is no longer counted as a culprit package.** dephawk watches
  dependencies, but reading your own `.env` still produced "1 package touched
  something sensitive" pointing at `(your code)`. Culprits now count dependencies
  and unattributed calls only; when the only flagged rows are yours, the report
  says so instead of naming a package count. Your rows are still listed —
  silence would be worse than a wrong number.

## [0.4.2] — 2026-08-03

### Security

- **dephawk could leak a secret through its own report.** A `process.spawn`
  event's detail is the entire command line, recorded verbatim — so
  `exec('curl -H "Authorization: Bearer ghp_…"')` wrote that token into the
  console report, `.dephawk/report.html`, the SARIF and the JSONL sink.
  Reproduced with 0.4.1: the token appears twice in the SARIF and once in the
  HTML. 0.4.0 made it worse by publishing those places — the GitHub Action puts
  the report in the **job summary**, which is public on a public repository, and
  `upload-sarif: true` puts it in code scanning. A tool whose whole claim is that
  your secrets stay put must not be the thing that moves one.

  Secret-looking values are now redacted out of every recorded `detail` and
  `reason`, and out of the blocked-call error that reaches stderr: by name
  (`--token=***`, `NPM_TOKEN=***`, `?access_token=***`, reusing the same
  name heuristic as env detection), by credential syntax (`Bearer ***`,
  `https://user:***@host`), and by known token shape (`ghp_***`,
  `github_pat_***`, `npm_***`, `glpat-***`, `xoxb-***`, `sk-***`, `AKIA***`,
  `eyJ***`). The prefix survives, because knowing _which_ kind of token was on
  the command line is the part you can act on.

  Redaction happens in `createEvent` — after policy has evaluated the real
  request, so rules still match what actually happened, and before any reporter
  sees it. Stack frames are left alone (paths and line numbers). It is a
  heuristic like every other rule in `domain/`: it catches the common forms, and
  the README now says plainly that the artifacts remain sensitive.

## [0.4.1] — 2026-08-03

### Fixed

- **`npx dephawk …` did nothing at all.** Neither did a global install, nor
  `node_modules/.bin/dephawk`: exit 0, no output, nothing monitored. Every
  package manager installs a `bin` as a symlink, and the CLI's "am I the program
  being run?" check compared `process.argv[1]` (the link) against
  `import.meta.url` (the file it points at, because Node resolves the main
  module's real path). That was false for every installed copy since 0.1.0. It
  only ever worked when invoked by path — which is how the test suite and
  `npm run demo` invoke it, so nothing caught it. The check now compares real
  paths, and a regression test runs the built CLI through a symlink.

## [0.4.0] — 2026-08-03

Adoption. 0.3.0 closed the holes; this release is about the tool being reachable:
two lines to gate a pull request, a policy dephawk drafts for you instead of a
blank file, and coverage for the recon step and the credential stores recent npm
attacks actually go for.

### Added

- **A published GitHub Action.** Adopting dephawk in CI is now two lines —
  `uses: actions/checkout@v4` and `uses: KirtashDev/dephawk@vX.Y.Z` — instead of
  a hand-written `npx` step plus the `continue-on-error` dance needed to make the
  SARIF upload survive a failing gate. The action captures dephawk's exit code,
  writes the report to the **job summary** (no permissions required), optionally
  uploads the SARIF to code scanning, and only then fails the job. Its defaults
  cannot turn a passing build red: `fail-on` starts at `blocked`, which observe
  mode never triggers. The dephawk version comes from the action reference
  (`@v1.2.3` runs `dephawk@1.2.3`), so pinning the action pins the tool. See
  [ADR 0007](docs/adr/0007-a-published-github-action.md).
- **`dephawk init <command>`** — watches a run and writes the
  `dephawk.config.js` that would have let it pass. Enforcing was easy to
  describe and miserable to start: every dependency that legitimately reaches
  the network, shells out or reads `.npmrc` needed a hand-written rule before
  the first green run, which is what kept `--enforce` switched off. The draft
  grants what the run **did**, not what is safe — so it carries the observations
  that produced each rule, lists open-ended grants (`spawn`, `native`, `eval`)
  at the top for review, and never grants anything it could not attribute to a
  package. Refuses to overwrite an existing config without `--force`; `--out`
  chooses the path.
- Filesystem patterns in a policy may start with `~/`, expanded on load, so a
  committed config is not tied to one machine's home directory.
- **`--fail-on <level>`** — dephawk can now fail a command on what it found,
  which it previously could not do at all: `run` returned only the child's exit
  code, so an observe-mode run that watched a dependency read `~/.ssh/id_rsa`
  still exited 0. Levels are `none` (default), `blocked`, `violation` and
  `sensitive`; findings at or above the level exit **2**, while a command that
  failed on its own terms keeps its own exit code. `violation` is the one for
  CI: it fires on what _would_ be blocked, so a pull request fails on the
  finding without enforcement having to break the build first.
- **`--sarif <path>`** — SARIF 2.1.0 output for GitHub code scanning, so
  findings become annotations on the pull request instead of something to go and
  read in a log. Results carry the offending dependency's file and line where
  that file is inside the project, and stable fingerprints so a finding is not
  reopened on every run. Validated against the SARIF multitool.

- Releases are published from a tagged GitHub Actions workflow using npm
  **trusted publishing** (OIDC) and **provenance**
  (`publishConfig.provenance`). There is no npm token anywhere — not in a
  secret, not on a laptop: npm trusts this repository and this workflow file
  directly, and the runner proves who it is on each run. Every tarball carries a
  signed attestation linking it to the commit and workflow run that produced it,
  which `npm audit signatures` verifies. The workflow re-runs the full check
  suite against the tag rather than trusting `main`, and refuses to publish when
  the tag disagrees with `package.json`.

  Both mechanisms require a supported CI, so `npm publish` from a laptop now
  fails rather than shipping something unattested.

- **Reconnaissance is now watched** as `fs.read`: directory listing (`readdir`,
  `opendir`) and symlink targets (`readlink`), in their sync, callback and
  `fs.promises` forms. Listing `~/.ssh` names every key on the machine and every
  host in `known_hosts` without opening one of them — the step before the theft,
  and previously invisible on two counts: the members were not patched, and the
  sensitivity rules only matched paths _inside_ a secret directory, never the
  directory itself. `realpath` stays uncovered on purpose: module resolution
  calls it constantly, so it would report far more than it caught.

### Changed

- **Sensitivity rules cover what recent npm attacks actually go for.** New:
  `.git-credentials`, `~/.config/gh/hosts.yml` (a GitHub token), `~/.azure`,
  `.pypirc`, key material by extension (`*.pem`, `*.key`, `*.p12`, `*.pfx`,
  `*.jks`, `*.keystore`, `*.ppk`, `*.kdbx`), OS credential stores (macOS
  keychains, GNOME Keyring, Windows Credential Manager and DPAPI master keys),
  **crypto wallets** (geth keystores, Electrum, Monero, Solana, NEAR, Exodus,
  `wallet.dat`, and browser-extension vaults such as MetaMask and Phantom),
  `/proc/*/environ` (every environment variable in one read, without touching
  `process.env`), per-environment dotenv files (`.env.production`, not just
  `.env`), and the remaining SSH key names (`id_dsa`, `id_ecdsa`). `~/.kube` and
  `~/.docker` are now sensitive as directories rather than only through one file
  each.

  Matching is now **case-insensitive**: macOS and Windows filesystems are, so
  `~/library/keychains/…` opened the same file as `~/Library/Keychains/…` and a
  case-sensitive list handed anyone a one-character bypass.

  The extension tier deliberately does **not** apply inside `node_modules`: a
  `.pem` shipped with a package is a CA bundle or a test fixture, not your
  secret, and flagging those would make every TLS-using dependency noisy enough
  to be ignored. Location-based rules still apply there — no package ships your
  SSH key.

## [0.3.0] — 2026-08-03

Three ways a dependency could get out from under dephawk, each reproduced end to
end and each now covered by a regression test. If you rely on dephawk to gate
anything, upgrade.

### Security

- **Attribution bypass.** A dependency could evade policy entirely — including
  under `--enforce` — by deferring a sensitive call through a callback it did
  not define, e.g. `setTimeout(fs.readFileSync, 0, '~/.ssh/id_rsa')` or
  `.then(fs.readFileSync)`. No frame of the package survived to the moment of
  the call, and the resulting `package: null` was indistinguishable from "your
  own code", which policy allows unconditionally. Attribution now reports a
  third origin, `unknown`, which is evaluated against the default policy bucket
  instead of being trusted. See
  [ADR 0004](docs/adr/0004-async-attribution-and-unknown-origin.md).
- **Guard audit-log tampering.** The shared sink `dephawk guard` writes to lives
  in the temp directory and its path is handed to every monitored process in
  `DEPHAWK_SINK`, so a malicious lifecycle script could
  `fs.truncateSync(process.env.DEPHAWK_SINK, 0)` and erase every event its
  predecessors had recorded — the aggregated report then came back clean.
  Writing to dephawk's own files is now refused for every origin and in **both**
  modes, and dephawk writes the sink through a descriptor opened before the `fs`
  surface is patched so it needs no exemption for itself. The sink also moved
  into a `mkdtemp` 0700 directory: the old `dephawk-guard-<pid>-<now>.jsonl`
  name was guessable enough to be pre-created as a symlink by a local attacker.
  See [ADR 0005](docs/adr/0005-protecting-the-guard-audit-log.md).
- **Spawning out of monitoring.** dephawk reaches a process tree by inheritance,
  so a dependency could leave a whole subtree unwatched by spawning with
  `NODE_OPTIONS` and `DEPHAWK_*` deleted — from the child's environment, or from
  `process.env` before spawning with none. The spawn was recorded and everything
  the child then did was invisible. Monitoring is now restored into every child
  that is allowed to start, preserving whatever else the caller set, and the
  spawn's report line names what had to be put back. See
  [ADR 0006](docs/adr/0006-re-attaching-monitoring-to-children.md).

### Added

- `SchedulerInterceptor` — records the stack at the point a detached built-in is
  scheduled (`setTimeout`/`setInterval`/`setImmediate`, `queueMicrotask`,
  `process.nextTick`, `Promise.prototype.then`) and carries it through
  `AsyncLocalStorage`, so deferred calls are still attributed to the package
  that armed them rather than merely denied as anonymous. Costs one `WeakSet`
  lookup per callback argument; stacks are captured only for the detached case.
- `fs` interception now covers the destructive members — `unlink`, `rm`,
  `rmdir`, `truncate`, `rename` and `copyFile` — as `fs.write`. Deleting a
  sensitive file used to pass unseen.
- Reports distinguish `(your code)` from `(unattributed)`.

### Fixed

- Reads of `process.env` made by Node's own implementation of an intercepted
  built-in are no longer attributed to the caller. `child_process` copies the
  whole environment inside `normalizeSpawnArguments` to build a child's env, so
  one `execSync('echo hi')` invented an `env.read` finding for every secret in
  the environment — and a drafted policy would then hand that package all of
  them. A secret the caller reads in its own code before spawning is still
  caught.
- Wrappers installed over Node built-ins now inherit the original's own
  properties, so API hung off them (`setTimeout[util.promisify.custom]`,
  `fs.realpath.native`) keeps working while dephawk is active.

### Changed

- `dephawk run` now aggregates the whole monitored tree and reports **once**,
  from the CLI, the way `guard` already did. Previously every monitored process
  printed its own report over the others, and — more to the point — the CLI
  never saw the events, so it could not decide an exit code or write SARIF. A
  command that never starts no longer produces an empty report.

Nothing else changes for `dephawk run`/`guard` users. These affect code that composes
a `Monitor` through the programmatic API:

- **Breaking.** `Attribution`, `CapabilityRequest` and `DhEvent` carry an
  `origin` (`dependency` | `application` | `unknown`). Consumers that build
  these values directly must supply it.
- **Breaking.** `JsonlSinkReporter`'s injectable `AppendFn` takes only the data
  now; the path is bound when the sink is opened.
- `Verdict` carries an optional `mandatory` flag, meaning "deny regardless of
  mode". Reserved for dephawk protecting its own audit log.
- `createInterceptors` accepts options (`protectedPaths`, `registerUrl`), and
  `buildMonitor` forwards them.

## [0.2.0] — 2026-07-25

### Added

- `dephawk guard <command>` — install-time guard. Runs an install (e.g.
  `npm ci`) and monitors every Node process it spawns, including dependency
  `pre`/`post`/`install` lifecycle scripts, aggregating them into one report via
  a shared JSONL sink (`DEPHAWK_SINK`). Catches attacks that run before your own
  code executes. Events are flushed on process `exit`, so a call blocked in
  `--enforce` is still recorded even though it crashes the offending script.
- Five new capability interceptors:
  - `net.resolve` — DNS (`dns.lookup`/`resolve*`/`reverse`, `dns.promises`, and
    `dns.Resolver`), gated by the same host allowlist as `net.connect`. Catches
    reconnaissance and DNS-tunnel exfiltration.
  - Raw sockets — `net.connect`/`createConnection`, `tls.connect`, and UDP
    (`dgram`), recorded as `net.connect`. Closes the raw-socket gap around HTTP.
  - `process.native` — native-addon loading via `process.dlopen`. New `native`
    per-package policy (default deny).
  - `code.eval` — dynamic code execution through the `vm` module. New `eval`
    per-package policy (default deny).
  - `worker_threads` — `new Worker(...)`, recorded as `process.spawn` (also an
    attribution-evasion vector), gated by the existing `spawn` policy.

## [0.1.1] — 2026-07-24

### Added

- `repository`, `homepage`, `bugs` and `author` metadata for the npm page.
- Refined npm keywords for discoverability.

### Changed

- `git`-based installs now build `dist/` automatically via a `prepare` script.

## [0.1.0] — 2026-07-24

### Added

- Initial release. Runtime supply-chain tripwire for Node.js dependencies.
- Capability interceptors: `fs.read`, `fs.write`, `net.connect`
  (http/https/fetch), `process.spawn`, `env.read`, `os.info`.
- `observe` and `enforce` modes; per-package declarative policy
  (`dephawk.config.js`) with host/path globs and env allowlists.
- Stack-trace attribution to the exact package (scoped + nested aware).
- Console report + self-contained shareable `.dephawk/report.html`.
- `dephawk run <cmd>` CLI and `--import dephawk/register` entrypoint.
- Hexagonal architecture, zero runtime dependencies, ≥90% core coverage.

[0.20.0]: https://github.com/KirtashDev/dephawk/releases/tag/v0.20.0
[0.6.17]: https://github.com/KirtashDev/dephawk/releases/tag/v0.6.17
[0.6.16]: https://github.com/KirtashDev/dephawk/releases/tag/v0.6.16
[0.6.15]: https://github.com/KirtashDev/dephawk/releases/tag/v0.6.15
[0.6.14]: https://github.com/KirtashDev/dephawk/releases/tag/v0.6.14
[0.6.13]: https://github.com/KirtashDev/dephawk/releases/tag/v0.6.13
[0.6.12]: https://github.com/KirtashDev/dephawk/releases/tag/v0.6.12
[0.6.11]: https://github.com/KirtashDev/dephawk/releases/tag/v0.6.11
[0.6.10]: https://github.com/KirtashDev/dephawk/releases/tag/v0.6.10
[0.6.9]: https://github.com/KirtashDev/dephawk/releases/tag/v0.6.9
[0.6.8]: https://github.com/KirtashDev/dephawk/releases/tag/v0.6.8
[0.6.7]: https://github.com/KirtashDev/dephawk/releases/tag/v0.6.7
[0.6.6]: https://github.com/KirtashDev/dephawk/releases/tag/v0.6.6
[0.6.5]: https://github.com/KirtashDev/dephawk/releases/tag/v0.6.5
[0.6.4]: https://github.com/KirtashDev/dephawk/releases/tag/v0.6.4
[0.6.3]: https://github.com/KirtashDev/dephawk/releases/tag/v0.6.3
[0.6.2]: https://github.com/KirtashDev/dephawk/releases/tag/v0.6.2
[0.6.1]: https://github.com/KirtashDev/dephawk/releases/tag/v0.6.1
[0.6.0]: https://github.com/KirtashDev/dephawk/releases/tag/v0.6.0
[0.5.0]: https://github.com/KirtashDev/dephawk/releases/tag/v0.5.0
[0.4.3]: https://github.com/KirtashDev/dephawk/releases/tag/v0.4.3
[0.4.2]: https://github.com/KirtashDev/dephawk/releases/tag/v0.4.2
[0.4.1]: https://github.com/KirtashDev/dephawk/releases/tag/v0.4.1
[0.4.0]: https://github.com/KirtashDev/dephawk/releases/tag/v0.4.0
[0.3.0]: https://github.com/KirtashDev/dephawk/releases/tag/v0.3.0
[0.2.0]: https://github.com/KirtashDev/dephawk/releases/tag/v0.2.0
[0.1.1]: https://github.com/KirtashDev/dephawk/releases/tag/v0.1.1
[0.1.0]: https://github.com/KirtashDev/dephawk/releases/tag/v0.1.0
