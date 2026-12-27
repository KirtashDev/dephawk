# What 131 popular npm packages do when you install and import them

_2026-12-27 · [the data](data/popular-packages.json) ·
[the list](data/popular-packages.txt) ·
[the script](../scripts/survey-packages.mjs)_

A runtime monitor is only worth reading if most of what it watches is quiet.
So before asking anyone to run dephawk on their project, it was run on the
packages most projects are made of: 131 of them, each installed with its
scripts and then imported, with `dephawk x`.

**109 did nothing worth a row. 22 did. None tried to read a credential file,
and none was reported as stealing anything.** Running it also found four
things wrong with dephawk — one of them an install that was refused for no
reason — which are fixed in the same change and written up
[below](#what-it-found-wrong-with-dephawk).

|                                                             | packages |
| ----------------------------------------------------------- | -------: |
| surveyed                                                    |      131 |
| nothing listed                                              |      109 |
| something listed                                            |       22 |
| — loaded native code                                        |        9 |
| — patched the module loader, or compiled WebAssembly        |        9 |
| — started a process                                         |        8 |
| — read an environment variable named like a secret          |        5 |
| — reached the internet                                      |        2 |
| — a recognised attack technique (done by a legitimate tool) |        1 |
| — tried to read a credential file                           |        0 |

## How it was run

```bash
node scripts/survey-packages.mjs docs/data/popular-packages.txt out.json
```

For each name, `dephawk x <package> --json`: `npm install` in a throwaway
directory (lifecycle scripts included), then `import('<package>')`, in observe
mode — nothing is blocked, the point is what they do when let.

- The home directory was an empty scratch directory and the environment was
  rebuilt from `PATH` and `TMPDIR` alone, so there was no key, token or
  settings file for a package to find. An attempt to read one is still a row:
  the call is recorded before it is made.
- npm resolved the newest release at least seven days old
  (`min-release-age=7`), so nothing published that week ran. Where a package
  had a release that week, what ran is the one before it — which matters for
  one row below.
- The build is the one released as 0.19.2, with the four fixes described
  below. The data file says 0.19.1 because the version had not been bumped
  when it ran; the published 0.19.1 gives the wrong rows those fixes removed.
- macOS on arm64, Node 24.19, npm 11.17. This npm still runs install scripts;
  npm 12 does not by default.

What this does not show: what a package does when you _use_ it. Importing
`axios` makes no request; calling it does. File access inside the throwaway
directory is left out (that is npm unpacking and Node loading modules), and so
is what npm itself does. And nothing listed means nothing was seen — it is not
a statement that a package is safe.

The list was chosen by hand, not by download rank: names most Node developers
have installed, with years of history, across utilities, servers, databases,
frameworks, build tools, test tools, native packages and SDKs. Packages whose
install downloads a browser (Puppeteer, Playwright, Electron, Cypress) were
left out for size.

## What the 22 did

### Loaded native code — 9

`sqlite3`, `@swc/core`, `rollup`, `vite` (through `rolldown`), `nx`, `lerna`
(through `nx`), `sharp`, `bcrypt`, `argon2`.

This is the row to care about most and the one dephawk can do least with. A
`.node` file is machine code in your process: once it is loaded, no JavaScript
monitor sees what it does. dephawk reports the load, can refuse it per package
(`native: false`), and `--sandbox` puts the operating system underneath. Nine
of 131 is also the size of that blind spot in an ordinary project: small, and
all of it build tools, image and crypto libraries, and one database driver.

`nx` copies its binary to `/tmp/.nx/<uid>/native-cache/` and loads it from
there, outside `node_modules`.

### Started a process — 8

| package            | what it ran                                                                                   |
| ------------------ | --------------------------------------------------------------------------------------------- |
| `esbuild`, `tsx`   | `esbuild --version` — the install script checking the binary it just placed                   |
| `turbo`            | its platform binary, on import                                                                |
| `nx`, `lerna`      | `git remote -v`, `git rev-parse --is-shallow-repository`, `git rev-list --max-parents=0 HEAD` |
| `nodemon`          | `ps`, through `pstree.remy`                                                                   |
| `bcrypt`, `argon2` | `node-gyp-build` and its self-test: the install script that picks a prebuilt binary           |

Importing `nx` runs `git` three times before you have asked it for anything.

### Reached the internet — 2

Both during the install, both to fetch a binary:

- **`prisma`** 7.10.1 downloads its schema engine from `binaries.prisma.sh`,
  writes it to `~/.cache/prisma/…` and makes it executable. (Prisma 8.0.1 was
  five days old that day and did not run. It has no install script and
  downloads nothing, so `npx dephawk x prisma` shows a different report from
  this one; `npx dephawk x prisma@7.10.1` shows this one, on a machine with no
  `~/.cache/prisma` yet.) dephawk names that
  `executable-drop`: a file made executable outside the project and outside
  `node_modules` is the step a dropper takes between download and run. Here a
  legitimate tool takes it, and it was the only named technique in 131
  packages. This is what a policy grant is for —
  `fs: { executable: ['~/.cache/prisma'] }` for that one package — and why
  the finding is worth having: the same row from a package that is not Prisma
  is the one to stop on.
- **`sqlite3`** downloads a prebuilt binary from its GitHub releases, through
  `simple-get`.

### Read an environment variable named like a secret — 5

| package       | what it read                                                                                               |
| ------------- | ---------------------------------------------------------------------------------------------------------- |
| `nx`, `lerna` | `NX_CLOUD_AUTH_TOKEN`, `NX_CLOUD_ACCESS_TOKEN`, `NX_WORKSPACE_REPO_KEY`; `DOTENV_KEY` through `dotenv`     |
| `pm2`         | `PM2_SECRET_KEY`, `SECRET_KEY`, `KEYMETRICS_SECRET`, `PM2_PUBLIC_KEY`, `PUBLIC_KEY`, `PM2_IO_ACCESS_TOKEN` |
| `next`        | four `NEXT_PRIVATE_*` variables                                                                            |
| `stripe`      | `CLAUDE_CODE_CHILD_SESSION`                                                                                |

The first two rows are a tool reading its own credentials as soon as it is
installed or imported. `pm2`
also reads `SECRET_KEY` and `PUBLIC_KEY`, with no prefix — names another
program on the machine may well be using for something else.

The last one is the most interesting row in the survey. The Stripe SDK looks,
when it is loaded, for the variables Claude Code sets, and its changelog says
why: since 22.5.0 it emits a hint about its Claude Code plugin when it finds
them. Nothing is wrong with that. It is listed because the variable's name
looks like a session credential, and it is worth knowing for a different
reason: a library you import can tell that an AI agent is the one running it,
and behave differently when it is. This one says so in its changelog.

### Patched the module loader, or compiled WebAssembly — 9

`tsx`, `next` and `nx` hook Node's module loader (`Module._resolveFilename`,
`Module._load`, `module.registerHooks`); `handlebars` registers `.hbs` and
`.handlebars` as loadable extensions; `ts-node` enumerates the global object.
`mongoose` and `mysql2` compile WebAssembly through `bson` and `long`, as does
`protobufjs`; `tsx` does it itself.

All expected for what these packages are. Listed because a loader hook is also
how a dependency gets in front of every module you load after it.

## What it found wrong with dephawk

Four defects, none of which the test fixtures had shown — the fixtures are
packages written to attack, and these are packages written to work. All fixed
in the change that added this page
([ADR 0028](adr/0028-what-a-package-ships-is-not-a-plant.md)).

**It refused an ordinary install.** Checking a claim on this page meant
installing a few of these packages under `guard --enforce`, and npm failed.
Old packages ship their `.travis.yml`, newer ones their `.github/workflows/`:
23 such files in a tree of 213 packages. dephawk names a write of a CI
pipeline definition as the Shai-Hulud worm's persistence step, wherever the
file is, and a named technique is refused even to npm. So
`dephawk guard --enforce npm install pump` did not install pump, and neither
did a clean install of dephawk's own dependencies. A pipeline runs from the
root of a repository; a copy under `node_modules` is a file. npm may now
unpack one, as it always could a `package.json`. A dependency that writes one
is still named — and a link under `node_modules` that leads back to the root,
which is the obvious way to turn npm's allowance into a plant, is followed
and judged for where it lands.

**It reported npm's work as the package's.** npm 11 ships `undici`, which
compiles its HTTP parser from WebAssembly. `dephawk x fsevents` — a package
with no dependencies at all — listed `undici → eval WebAssembly.compile`, and
so did `vite`, `vitest`, `nodemon`, `pm2` and `tsx`. npm's own libraries were
recognised by a list of names, and a list of names goes stale the day npm
ships a new one. They are now recognised by where npm lives, the way `guard`
does it. Six packages had these rows in the first run, and for two of them
it was all they had.

**It called a socket file "the network".** `pm2` reads its secret-named
variables and then connects to `~/.pm2/interactor.sock`, its own daemon. The
first run reported that as _likely credential exfiltration_ — for one of the
most installed packages on the registry. A socket file on the same machine is
no longer the second half of that finding.

**The summary for agents left out the network.** `dephawk x --json`, and the
MCP tools an AI agent calls, listed a call only when it was "sensitive". A
connection that no policy grants is a row in the report a person reads and was
missing from the one an agent reads: asked what `prisma` does, the summary
said it makes a file executable and not that it downloads it first. And asked
about an install, the MCP tool listed npm's own work as findings: for
`npm install pump`, four packages "touching something sensitive" across 56
calls and two attack techniques recognised, every one of them npm. It now
counts those and lists what the dependencies did.

Still wrong, and open:

- **Names are a crude test for secrets.** `NEXT_PRIVATE_TRACE_ID` and
  `CLAUDE_CODE_CHILD_SESSION` are flags, not credentials. They are listed
  because `PRIVATE` and `SESSION` are in the name.
- **A variable that is not set reads the same as one that is.** Every
  environment row above is a package asking for a variable that did not
  exist. The report does not say so.
- **One download is three rows**: the URL, the host and port, and the DNS
  lookup.

## What this says about using it

If you write a policy for a project built from these packages, 109 of them
need no line in it, and most of the other 22 need one: `native: true`, a
binary it may run, a host it may download from. That is the difference
between a report that is read and one that is not — the row with something in
it is the exception.

It also says where the tool is weak. Nine packages load native code, and from
that point dephawk is taking their word for it.

## Run it yourself

```bash
git clone https://github.com/KirtashDev/dephawk && cd dephawk
npm ci && npm run build
node scripts/survey-packages.mjs docs/data/popular-packages.txt out.json
```

About four minutes. It executes every package on the list, in an empty home
directory; read the top of the script before pointing it at a list of your
own. One package at a time is `npx dephawk x <package>`.

If a row here is wrong about a package you maintain, or your own project's
report is noisy,
[that is the most useful issue to open](https://github.com/KirtashDev/dephawk/issues/92).
