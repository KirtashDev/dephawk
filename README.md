<div align="center">

# 🦅 dephawk

### A hawk-eyed watch on your npm dependencies.

**See — and block — what your dependencies actually do at runtime:**
reading your SSH keys, phoning home, spawning shells.

Open source (MIT) · zero dependencies · no account · no telemetry

**[dephawk-web.vercel.app](https://dephawk-web.vercel.app)** — see what popular packages do, and how to wire it into your AI agent.

[![website](https://img.shields.io/badge/demo-dephawk--web.vercel.app-7aa2f7)](https://dephawk-web.vercel.app)
[![npm](https://img.shields.io/npm/v/dephawk.svg)](https://www.npmjs.com/package/dephawk)
[![downloads](https://img.shields.io/npm/dm/dephawk.svg)](https://www.npmjs.com/package/dephawk)
[![CI](https://github.com/KirtashDev/dephawk/actions/workflows/ci.yml/badge.svg)](https://github.com/KirtashDev/dephawk/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![node](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](#)
[![stars](https://img.shields.io/github/stars/KirtashDev/dephawk?style=social)](https://github.com/KirtashDev/dephawk)

</div>

---

You install one package. It has 40 transitive dependencies. Any one of them can
read `~/.ssh/id_rsa`, grab your `NPM_TOKEN`, and POST it to a server you've never
heard of — and you'll never know.

`dephawk` circles above your code and **watches every dependency**. The moment one
touches your filesystem, opens a socket, spawns a process, or reads a secret from
the environment, dephawk records it, attributes it to the exact package, and —
if you want — **blocks it**.

```bash
npx dephawk run npm test            # watch: what do my dependencies do while my tests run?
npx dephawk guard --enforce npm ci  # block: a postinstall that goes for your keys is refused
npx dephawk x esbuild               # vet one package in a throwaway sandbox
```

No config file, no sign-up, nothing to add to your code. It says
[what it cannot do](#how-it-works-and-what-it-cant-do) as plainly as what it
can — and it is open source to be built with other people:
[here is where to start](#contributing).

<div align="center">

![dephawk detonating an unreviewed release that steals decoy credentials and judging it malicious; the OS sandbox refusing `cat` a private key and refusing `curl` a host nobody granted; then one dependency listing ~/.ssh, going for the browser's saved passwords and a wallet key, planting a Claude Code AI-agent hook (the 2026 keyv worm's move), reading an npm token, reaching for Node's raw internal bindings, running a WebAssembly payload, opening a backdoor port, shelling out with a credential and exfiltrating over a raw socket — every call named and blocked, and the build failed](assets/demo.gif)

</div>

Those thirty seconds are the pitch, in three acts.

**Detonate it.** `dephawk feed` installs a release nobody has looked at where
there is nothing to take — home hidden, decoy credentials in its place, no way
out — watches it steal the decoys and plant a CI workflow, and says
`MALICIOUS`, with each finding it rests on.

**The kernel says no.** Neither `cat` nor `curl` is JavaScript, so no
interceptor is involved: under `--sandbox` the operating system refuses the
private key (`Operation not permitted`), and lets the process tree reach the
one host that was granted and no other — `REFUSED`, by name.

**Named, and blocked.** One dependency already in your app lists your `~/.ssh`,
goes for **Chrome's saved passwords** (`Login Data` and the `Local State` key
that decrypts them) and a wallet key, plants an **AI-agent hook**, reads your
`NPM_TOKEN`, grabs Node's **raw internal bindings**, runs a **WebAssembly**
payload, opens a **backdoor port**, shells out with a bearer token and
exfiltrates over a **raw socket to a hardcoded IP**. Fourteen calls: dephawk
names the package behind every single one — not one line says "unattributed"
— redacts the token out of its own report, blocks them all and fails the build.

> 📺 **Run it yourself:** `npm run demo:feed` (detonate), `npm run demo`
> (observe) and `npm run demo:enforce` (block). The recording above is those
> same samples, made with [`vhs`](https://github.com/charmbracelet/vhs):
> `vhs assets/demo.tape`. Both samples simulate an attack and exfiltrate
> nothing. In the first, every path is a made-up filename that does not exist,
> the backdoor binds loopback on an OS-assigned port and closes immediately,
> and the two exfil targets are a `.invalid` host (RFC 6761) and a
> `203.0.113.x` documentation address (RFC 5737) that routes nowhere
> ([see for yourself](examples/demo/node_modules/sneaky-dependency/index.js)).
> The second reads only to count what it found, posts that count to the same
> `.invalid` host, and plants its "workflow" inside its own directory
> ([here](examples/demo/just-published/setup.js)).

## Next to the other tools

There is no single best tool here: they answer different questions.

| kind                           | examples                                         | the question it answers                    | when            | names the package | holds against native code |
| ------------------------------ | ------------------------------------------------ | ------------------------------------------ | --------------- | ----------------- | ------------------------- |
| install firewall               | Socket Firewall, Aikido Safe Chain, Datadog SCFW | is this package on a list of known malware | before download | yes               | not applicable            |
| per-package policy, in process | **dephawk**, LavaMoat, Sandworm Guard            | may this package do this                   | while it runs   | yes               | no                        |
| runtime permissions            | `node --permission`, Deno's flags                | may this process do this                   | while it runs   | no                | partly                    |
| kernel, in CI                  | StepSecurity Harden-Runner                       | may this job talk to this host             | while it runs   | no                | yes                       |

dephawk is the second row, and reaches into the other three with one policy
and one report: `--advisories` (known malware, before the install),
`--harden` (the runtime's own permissions) and `--sandbox` (the operating
system's, on macOS and Linux). Every refusal comes with the name of the
package that asked.

**Where it is behind:** a vendor's analysts will list some malware sooner than
the open feed dephawk reads; LavaMoat confines a package by construction, which
is stronger than tracing a call back to it; Windows has no sandbox. The whole
comparison, with sources, is in [`docs/comparison.md`](docs/comparison.md).

<details>
<summary><b>What it recognises</b> — 13 capability classes, 21 interceptors, the named techniques of the 2026 npm campaigns</summary>

> 🛡️ **Hardened release by release.** dephawk watches **13 capability classes**
> across **21 interceptors**, and every version closes another real bypass —
> **94 reproduced attack techniques blocked, and counting.** Each was
> demonstrated against a published build _before_ it was fixed; the running list
> is in the [CHANGELOG](CHANGELOG.md). Recent additions: **alternative-runtime
> escape** (a dependency spawning downloaded Bun/Deno to get out from under Node),
> **TLS teardown via `process.env`**, **OS service persistence** (systemd,
> launchd, cron, Run keys), **AI-assistant credential theft**, **detached
> processes** built to outlive the installer, **manifest tampering**
> (ChainDrop's propagation step), **local-service pivots** (Redis/Postgres/Docker
> socket), **DNS-tunnel exfiltration**, **resolved-IP
> network enforcement** (a dependency’s own `lookup` can’t point an allowlisted
> host at an internal/metadata IP — SSRF), **editor & AI-agent hook persistence**
> (the keyv/ChainDrop worm’s `.vscode/tasks.json` + `.claude/settings.json` move),
> **dead-drop / C2-relay naming** (blockchain RPC, paste sites, chat webhooks,
> IPFS), report-integrity in standalone mode, recursive `cp`/`rename` that planted
> persistence past every check,
> report-integrity (the console report can't be swallowed by hijacking `stderr`),
> armed heap-snapshot & diagnostic-report dumps, `node:sqlite` URL/Buffer paths &
> `ATTACH` (browser-credential theft), and closing an `Object.defineProperty`
> bypass of the module-loader guard.

> 🎯 **New in 0.13 — catches the move designed to defeat runtime monitoring.**
> npm v12 turned install scripts off by default, so the 2026 campaigns moved to
> triggers npm no longer runs — and the sharpest of them is **escaping Node
> entirely**: keyv/cacheable, ChainDrop, vpmdhaj, Phantom Gyp and the Nx Console
> backdoor all download standalone Bun and run stage 2 under it, explicitly to
> sidestep Node-level instrumentation. dephawk names that spawn
> **`alt-runtime-escape`** and refuses it, stopping the worm before its credential
> collector ever runs. Alongside it: **`tls-verification-disabled`** (a dependency
> setting `NODE_TLS_REJECT_UNAUTHORIZED=0`, as mastra did, so its traffic survives
> any intercepting proxy), **`service-persistence`** (systemd units, LaunchAgents,
> cron, Windows Run keys, `authorized_keys` — including the keyv worm’s
> `gh-token-monitor` _token death watch_, which outlives credential rotation), and
> **`ai-credential-theft`** (reads of `~/.claude`, `~/.codex`, `~/.cursor`,
> `~/.gemini`, Copilot — what jscrambler went for).
>
> 🎯 **New in 0.14 — the moves that leave no connection and no file to see.**
> **`dns-tunnel-exfil`**: node-ipc gzips 90+ credential categories, cuts the
> archive into DNS-label-sized base64 chunks and ships them out as TXT queries,
> pointing its own resolver at 1.1.1.1 first so host DNS monitoring never sees
> them — no TCP connection is ever made. **`detached-process`**: the options
> object never reached the report, so `{ detached: true, stdio: 'ignore' }` plus
> `.unref()` looked like an ordinary spawn while the installer exited clean and
> the payload kept running. **`manifest-tamper`**: ChainDrop's propagation step,
> rewriting an installed `package.json` to inject a `preinstall` hook.
> **`local-service-pivot`**: the Strapi campaign's local Redis → crontab →
> PostgreSQL chain, and the Docker control socket that is a one-step container
> escape.
>
> This sits on the **attack-recognition layer** that also names the other worm
> moves: **cloud instance-metadata SSRF** (evasion-resistant to decimal/hex/IPv6),
> **editor & AI-agent hook persistence** (the keyv/ChainDrop `.vscode/tasks.json`
>
> - `.claude/settings.json` move), **CI/CD & git-hook persistence** across 18+
>   providers, **registry self-replication** (`npm publish`), **dead-drop / C2
>   relays** (blockchain RPC incl. Solana and ICP, Nostr, paste sites, chat
>   webhooks, IPFS, ephemeral tunnels), and — the signature every stealer shares —
>   **likely credential exfiltration** (the same dependency reads a secret and _then_
>   reaches the network). Each finding says, in one plain line, what it is.

</details>

## Why

Supply-chain attacks on npm are now routine: typosquats, hijacked maintainer
accounts, malicious post-install scripts. Static scanners (Socket, `npm audit`)
help, but they can't see what obfuscated or dynamically-loaded code _does when it
runs_. `dephawk` is the runtime tripwire: it doesn't guess from the source, it
watches the actual behavior.

## Quick start

**Observe mode** (default — records everything, blocks nothing):

```bash
npx dephawk run npm test
npx dephawk run node ./build.js
```

**Enforce mode** (block anything not explicitly allowed):

```bash
npx dephawk run --enforce npm start
# or:  DEPHAWK_MODE=enforce npx dephawk run npm start
```

Or wire it into any Node process directly (honours `DEPHAWK_MODE`):

```bash
node --import dephawk/register ./your-app.js
```

On exit, dephawk prints the summary above and writes a shareable, self-contained
**`.dephawk/report.html`**.

**Guard your install** (the attack surface that runs _before_ your code):

```bash
npx dephawk guard npm ci
```

`guard` runs the install and watches **every Node process it spawns** — the
package manager itself and each dependency's `preinstall`/`postinstall`/`install`
lifecycle script — then prints **one aggregated report** attributing any
capability use to the exact package. This is where a huge share of real
supply-chain attacks fire: a malicious `postinstall` reads your `~/.ssh` key or
`NPM_TOKEN` and phones home the moment you `npm install`, long before your app
ever starts. (Under the hood, `run` monitors one process; `guard` aggregates
across the whole spawned tree via a shared sink.)

What the package manager does to be a package manager — reading its settings
and environment, talking to its registry, unpacking into `node_modules` — is
**counted in one line under the report, not listed**, so what is on the page is
what your dependencies did:

```
dephawk: npm itself — 19 calls set apart from the report: its environment (5), its settings (3), its registry (4), the files it unpacked (7).
```

It is recognised by where the command you ran really lives, never by a package
name, and only for that kind of call: a process it starts, a credential file, a
host that is not its registry are always listed, whoever made them.
`--show-installer` lists everything, and the HTML report always does
([`docs/adr/0019`](docs/adr/0019-the-installers-own-work-set-apart.md)).

The same goes for `dephawk run npm test`, or any `run` of a package manager:
npm's own work is counted in that one line, and so is npm starting your own
script, so the rows left are what your dependencies did.

To **block** at install time, add `--enforce` — no policy needed:

```bash
npx dephawk guard --enforce npm ci
```

The package manager is let do what an install consists of (its settings, its
registry, unpacking, starting the scripts npm was told to run), **only in its
own process and only when every frame of the call is its own code**; a
lifecycle script that reads your `~/.ssh` key or `NPM_TOKEN`, or phones home,
is refused in its own process. A script that loads npm's own libraries to do
it gets nothing: it is not npm's process. `--strict-installer` gives the
package manager no such allowance
([`docs/adr/0020`](docs/adr/0020-what-the-installer-may-do.md)). A lifecycle
script that is not JavaScript (`curl … | sh`) is outside what this layer sees —
add `--sandbox` for the kernel to hold it.

The sink is the one thing dephawk defends in **both** modes: a lifecycle script
that tries to write to it — the obvious move for erasing its own tracks — is
refused even under `observe`, and the attempt is reported. Everything the
monitored program does to its _own_ files still merely gets recorded in observe
mode. See
[`docs/adr/0005`](docs/adr/0005-protecting-the-guard-audit-log.md).

## Use it from your AI coding agent (MCP)

AI coding agents — Claude Code, Cursor, Windsurf — install and run npm
dependencies **without human review**, which is the exact blind spot the 2026
worms exploit. `dephawk mcp` runs dephawk as an [MCP](https://modelcontextprotocol.io)
server so the agent can watch what those dependencies actually do, at runtime,
from inside its own loop.

```bash
claude mcp add dephawk -- npx -y dephawk mcp
```

<details>
<summary>Cursor / Windsurf / other MCP clients (<code>mcp.json</code>)</summary>

```json
{
  "mcpServers": {
    "dephawk": { "command": "npx", "args": ["-y", "dephawk", "mcp"] }
  }
}
```

</details>

It exposes three tools:

- **`audit_package`** — vet a single package _before_ trusting it: dephawk installs
  it in a throwaway sandbox, runs it, and reports what it did, with a one-line
  verdict. _"Should I add this dependency? — ask dephawk first."_
- **`audit_command`** — run a command (an install, a build, a test) and get back
  a structured report of what its dependencies did: files read/written, hosts
  reached, processes spawned, secrets touched, any recognised attack technique,
  and likely credential-exfiltration chains. Observe-only — it records, it does
  not block.
- **`list_attack_techniques`** — the glossary of what dephawk recognises, so the
  agent can explain a finding in plain language.

### Make it automatic

```bash
dephawk hooks install                      # Claude Code (default); add --global for every project
dephawk hooks install --agent cursor,gemini,codex
dephawk hooks install --agent all
```

Wires a pre-shell-command guardrail into the agent so its `npm install` /
`npm ci` (and pnpm/yarn/bun) is **automatically** refused unless it goes through
dephawk — the agent doesn't have to remember to ask. Each agent gets its own
dialect, merged into its existing config without touching anything else:

| `--agent` | file (project, or `~` with `--global`) | hook                                                 |
| --------- | -------------------------------------- | ---------------------------------------------------- |
| `claude`  | `.claude/settings.json`                | `PreToolUse` on `Bash`                               |
| `cursor`  | `.cursor/hooks.json`                   | `beforeShellExecution`, fail-closed                  |
| `gemini`  | `.gemini/settings.json`                | `BeforeTool` on `run_shell_command`                  |
| `codex`   | `.codex/hooks.json`                    | `PreToolUse` on `Bash` — trust it once with `/hooks` |

Re-running is idempotent. And the files it writes are exactly the ones a
malicious dependency would plant its own hook in, so dephawk names any
_dependency_ writing them as `editor-hook-persistence`. Zero new dependencies —
the MCP server speaks JSON-RPC by hand.

## Vet a single package — `dephawk x`

Wondering what that one dependency actually does? Run it in a throwaway sandbox
and find out:

```bash
npx dephawk x some-suspicious-pkg
```

It installs the package (lifecycle scripts and all), imports it, and reports what
it did that reaches _outside_ the sandbox — your secrets, the network, a spawned
shell, any recognised attack technique — with npm's own install noise filtered
out. Observe by default; add `--enforce` to block, `--json` for a machine
summary. Takes a registry name, a `name@version`, or a local path/tarball.

### Detonate it instead — `dephawk feed` (experimental)

`x` watches a package on your machine. `feed` runs it where there is nothing to
take, and gives a verdict:

```bash
dephawk feed ./some-package            # a local directory or tarball
dephawk feed some-pkg@1.2.3 --disposable
dephawk feed --recent 200 --disposable --out feed.jsonl
```

The package is installed and imported inside the OS sandbox: your home
directory is hidden whole, the environment is built from nothing, and `HOME` is
a decoy with made-up credentials for a stealer to find. The network is closed
at the kernel — the registry during the install, nothing during the import. A
credential file read and then the network is `malicious`; so is a CI workflow
written, a cloud metadata endpoint, a publish. With `--recent` or `--since` it
reads the npm registry's change feed and detonates what was published in the
last day; `--list` shows what that would be and runs nothing.

`--disposable` is you saying the machine is thrown away afterwards — a CI
runner, a container, a VM. It is required for anything from the registry:
loopback stays open on macOS, and a process that detaches outlives the run.
And `quiet` means nothing was seen, not that there is nothing.

## In CI

Two lines, and every install in the repository is watched:

```yaml
- uses: actions/checkout@v4
- uses: KirtashDev/dephawk@v0
```

That runs `dephawk guard npm ci`, attributes anything sensitive to the
dependency that did it, and writes the report to the **job summary** — no
permissions, no extra steps. It cannot turn a passing build red on its own: the
default `fail-on` is `blocked`, which observe mode never triggers.

When you want a gate, add the two inputs that make one:

```yaml
- uses: KirtashDev/dephawk@v0
  with:
    command: npm ci # or: npm test, with subcommand: run
    fail-on: violation # fail on what policy denies, blocked or not
    upload-sarif: true # annotations on the pull request
```

For a program of your own (`subcommand: run`), `harden: true` also turns on the
runtime's permission system for what your policy grants to no package — see
[Hardening](docs/hardening.md).

`advisories: true` checks the lockfile against the known-malware advisories
before the install runs — see [below](#known-malware-before-the-install).

`upload-sarif` needs `permissions: { security-events: write }` on the job, which
is why it is opt-in. Every input, including `mode: enforce`, a `config` path and
a `working-directory`, is documented in [`action.yml`](action.yml); the reasoning
is in [`docs/adr/0007`](docs/adr/0007-a-published-github-action.md).

**On pinning.** The action runs the dephawk release its own reference names, so
the tag you choose picks the tool version too, at whatever precision you ask
for:

| reference    | runs            | means                                   |
| ------------ | --------------- | --------------------------------------- |
| `@v0`        | newest `0.x`    | fixes yes, major bumps no ← recommended |
| `@v0.6`      | newest `0.6.x`  | patches only                            |
| `@v0.6.3`    | exactly `0.6.3` | fully reproducible                      |
| a branch/SHA | newest release  | nothing to pin to                       |

`@v0` is the right default for a security tool: an exact pin means keeping the
bypasses a later version fixed, and a floating major still never carries you
across a breaking change to the action's inputs. Pin exactly only when you need
a reproducible build, and then treat it like any other dependency — something to
update, not to forget.

### Or wire the CLI up yourself

Observe mode records everything and blocks nothing — which used to mean it could
never fail a build. `--fail-on` gives it a verdict, and `--sarif` turns the
findings into annotations on the pull request:

```bash
npx dephawk run --fail-on violation --sarif dephawk.sarif npm test
```

`--fail-on violation` fails when policy denied anything, **whether or not the
call was actually blocked** — so a pull request that introduces a dependency
reading `~/.ssh` goes red without you having to enforce (and break) the build
first. Levels, loosest last:

| `--fail-on`      | fails when                                        |
| ---------------- | ------------------------------------------------- |
| `none` (default) | never; the exit code is the command's own         |
| `blocked`        | a call was actually prevented (enforce mode only) |
| `violation`      | policy denied a call, blocked or not              |
| `sensitive`      | anything sensitive was touched, even if permitted |

Exit code **2** means findings reached the threshold. If the command itself
failed, its own exit code is returned instead — that is the more immediate thing
to fix.

Wire the SARIF into GitHub code scanning:

```yaml
- run: npx dephawk run --fail-on violation --sarif dephawk.sarif npm test
  continue-on-error: true
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: dephawk.sarif
```

`continue-on-error` lets the upload run even when dephawk fails the job, so the
annotations appear on the pull request that caused them. (The action above does
this for you.)

## Known malware, before the install

Watching what a package does is the only defence against one nobody has
reported. For one somebody _has_, there is a cheaper answer: do not install it.

```bash
npx dephawk guard --advisories npm ci
```

Before `npm ci` runs, dephawk reads the lockfile and looks every package up in
the [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages)
advisories, served by [osv.dev](https://osv.dev):

```
dephawk: not running it — the lockfile names a package published as malware:

  flatmap-stream@0.1.1  MAL-2025-20690  Malicious code in flatmap-stream (npm)

Nothing was run. Remove what is listed from package.json and the lockfile, then try again.
```

After it runs, whatever the install added to the lockfile is looked up too —
that is the `npm install something-new` case, where there is nothing to read
beforehand. And the install itself is still watched, which is the part an
install firewall does not do: a package that is not on any list yet is the one
that matters.

- **It is off unless you ask**, because it sends your dependencies' names and
  versions to osv.dev. Nothing else is sent. Packages your lockfile resolves
  from a private registry are left out, and so is any scope you name:
  `--advisories-private @acme`.
- **If osv.dev cannot be reached**, dephawk says so and runs the command.
  `--advisories=strict` stops instead.
- **`--advisories-url <url>`** asks an OSV-compatible mirror of your own.
- Reads `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`,
  `pnpm-lock.yaml` and Bun's text `bun.lock`. Exit code 3.

It does not enforce a minimum package age: `npm install --before`, pnpm's
`minimumReleaseAge` and their equivalents do that at resolution time, where
they can pick an older version instead of failing. Reasoning in
[ADR 0015](docs/adr/0015-known-malware-before-the-install.md).

## What it watches

| Capability       | Examples caught                                                                                                                                                                                                                                                                                                           |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `fs.read`        | reading, **listing**, globbing, **copying**, **watching** or **blob-opening** `~/.ssh`, keychains, wallets, `.env`                                                                                                                                                                                                        |
| `fs.write`       | overwriting or **deleting** `~/.npmrc`, `authorized_keys`, other secret files                                                                                                                                                                                                                                             |
| `fs.executable`  | making a file **executable outside the project** and outside `node_modules` — `chmod`, `fchmod`, a creation mode, a copy of a program, or writing into one that is already there (the dropper's step between download and run)                                                                                            |
| `net.connect`    | `http`/`https`/`fetch`/`http2`, plus **raw `net`/`tls` sockets — even a bare `new Socket().connect(port, ip)`** — and UDP (`dgram`)                                                                                                                                                                                       |
| `net.resolve`    | `dns.lookup`/`resolve*` — recon and DNS-tunnel exfil (no TCP to see)                                                                                                                                                                                                                                                      |
| `net.listen`     | `net`/`http`/`http2` servers and `dgram.bind` — an inbound backdoor/C2 listener                                                                                                                                                                                                                                           |
| `process.spawn`  | `child_process.exec`/`spawn`/`fork`, `worker_threads` (the curl-pipe-sh), **`process.execve`** (the process replacing itself) and **`process.kill`** aimed at another process                                                                                                                                             |
| `process.native` | `process.dlopen` **and `process.binding`**, a directory handed to WebAssembly through **`node:wasi`**, and **`bun:ffi`** — raw runtime power outside the JS sandbox                                                                                                                                                       |
| `code.eval`      | `vm.*` (incl. `SourceTextModule`), **WebAssembly**, the **module-loader** (`_compile`/`require.extensions`/`module.register`), **`node:inspector`** (also when opened by `SIGUSR1` or `process._debugProcess`) and **`v8.setFlagsFromString`** — staged payloads, code injected into another package, a debugger backdoor |
| `process.memory` | `v8.writeHeapSnapshot`/`getHeapSnapshot`, `process.report.getReport` and raw reads through `bun:ffi` — dumping every in-memory secret and env var at once                                                                                                                                                                 |
| `env.read`       | a dependency reading `NPM_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `MYSQL_PWD`, a `DATABASE_URL` password, … — including `console.log(process.env)` whole-env dumps                                                                                                                                                               |
| `os.info`        | `os.userInfo`/`networkInterfaces`/`hostname` host profiling                                                                                                                                                                                                                                                               |
| `data.egress`    | **a secret seen in what is being sent** — `env:NPM_TOKEN → evil.example:443` — over any socket, TLS stream, datagram, HTTP/2 stream, `fetch`, `WebSocket`, pipe or DNS name, plain or base64/base32/hex/percent-encoded                                                                                                   |

Each event is **attributed to the specific package** that triggered it, so you
know exactly who's misbehaving.

**It reads what is sent, not only where.** A package that may read `NPM_TOKEN`
and may reach two hosts can, as far as those two rules go, send the token to
either. So dephawk fingerprints the secrets a process holds — its secret-shaped
environment, and the credentials files a dependency was allowed to read — and
looks for them in every outbound write. A hit is a flow, with both ends named:

```
  🚨  publish-helper  →  egress  env:NPM_TOKEN → collector.sketchy.example:443
```

That row is a fact — the token's bytes were in what went out — and it is all
dephawk claims. Whether the destination is the right one is yours to say, with a
[`flows`](#policies) entry; an SDK sending its key to its vendor produces the
same row. Only where no legitimate client sends a secret — packed into a DNS
query, or posted to a paste, webhook or tunnel endpoint — is it also labelled a
known attack technique (`secret-egress`).

The index holds hashes of 12-byte windows, never a value, and no report format
ever carries one. What it does _not_ catch is listed under
[How it works](#how-it-works-and-what-it-cant-do) — a secret that is XORed,
compressed or encrypted first leaves unseen.

**What counts as sensitive** — credentials and key material, by location and by
name: `~/.ssh`, `~/.aws`, `~/.azure`, `~/.gnupg`, `~/.kube`, `~/.docker`,
`~/.config/gcloud`, `~/.config/gh` (a GitHub token in `hosts.yml`), OS credential
stores (macOS keychains, GNOME Keyring, Windows DPAPI), **crypto wallets** (geth
keystores, Electrum, Solana, NEAR, Exodus, `wallet.dat`, browser-extension
vaults like MetaMask — the payload of choice in recent npm compromises),
**browser credential stores** (Chrome/Brave/Edge `Login Data` + `Local State`,
Firefox `logins.json` + `key4.db`, cookie DBs — what the 2025-26 stealer
campaigns went after), `.npmrc`, `.netrc`, `.env*`, `.git-credentials`,
`.pypirc`, `.pgpass`, `.vault-token`, `~/.terraform.d`, `*.pem`/`*.key`/`*.p12`/`*.kdbx`
outside `node_modules`, `/etc/passwd`, and `/proc/*/(environ|mem|maps)` (every env
var, or the whole process memory, in one read).
Matching is case-insensitive, and **listing** one of those directories counts as
reading it — `readdir('~/.ssh')` names every key on the machine without opening
one, and `readlink` says where a key really lives.

Aliases don't help either: a **hard link or symlink** that points a mundane name
at a secret is judged by what it really resolves to, caught at the moment the
alias is made or read. And **writing** a shell startup file (`~/.bashrc`,
`~/.zshrc`, …) is flagged as persistence — a payload that would run on every
future shell — even though _reading_ those files is left alone.

## Catching what a policy would allow

A policy answers "is this permitted?". It cannot answer the question you
actually have when a pull request bumps a dependency: **is this new?** The
interesting change is rarely a denial — it is a package that used to resolve one
host and now resolves two, both of which your rules happily allow.

Record what your dependencies do today, and commit it like a lockfile:

```bash
npx dephawk run --record .dephawk/baseline.json npm test
```

Then have CI say what changed:

```bash
npx dephawk run --replay .dephawk/baseline.json --fail-on new npm test
```

```
🦅 dephawk baseline — 2 new behaviours since the baseline was recorded

  + httpclient  →  read ./.npmrc
  + httpclient  →  dns telemetry.vendor.example
```

Details are canonicalised — the project root becomes `.`, your home directory
`~` — and counts, timestamps and ordering are left out, so a run on someone
else's machine or in CI produces the same file. Without `--fail-on new` it
reports and exits 0; the gate is the same `--fail-on` used everywhere else
rather than a second way to turn a build red.

**A baseline records what happened, not what is safe.** Recording a tree that is
already compromised makes that behaviour the norm, and every later run will
agree nothing changed. Re-record deliberately, and read the diff when you do.

## Getting a policy without writing one

Enforcing is easy to describe and miserable to start: a real project has
dependencies that legitimately reach the network, shell out and read `.npmrc`,
and every one of them needs a rule before the first green run. So let dephawk
write the first draft from a run it watched:

```bash
npx dephawk init npm test
```

That writes `dephawk.config.js` granting exactly what happened — then
`--enforce` passes, and anything _new_ a dependency starts doing gets caught.
(`--out <path>` writes it somewhere else; the file is CommonJS or an ES module,
whichever its name and your `package.json` make it.)

**Read it before you trust it.** The draft grants what the run **did**, not what
is safe: dephawk cannot tell a legitimate API call from exfiltration, so if
something malicious is already installed, its behaviour is in the file too.
Every entry carries a comment saying what produced it, and grants that hand over
open-ended power (`spawn`, `native`, `eval`) are listed at the top for review.
Calls dephawk could not attribute to a package are reported but never granted —
the only place to put them is the default bucket, which would weaken it for
everything at once.

The draft sets `authority: 'chain'`, and beside each grant writes the packages
that reached it during the run as `via`. Those names deserve the same reading
as the grants: each is a package allowed to spend that permission.

Paths under your home directory are written as `~/...`, so the file works on
someone else's machine and in CI.

Two things are left out or widened so the draft lasts, and the file says so
where it does it:

- **The package manager's own work is not drafted.** `dephawk init npm ci`
  writes rules for what your dependencies did, not for npm reading `.npmrc`
  or unpacking files — `guard` and `run` allow that without a rule. Add
  `--strict-installer` to draft it too.
- **A downloaded program is granted above its version.** A browser lands in
  `~/.cache/puppeteer/chrome/mac_arm-160.0.8195.19/…`; the draft grants
  `~/.cache/puppeteer/chrome/mac_arm-*`, one line for every file under it,
  so the policy still holds when the browser is updated. That is wider than
  what was seen, and the comment beside it says which versions were.

## Policies

Allow only what a package legitimately needs. dephawk looks for
`dephawk.config.js` in the working directory (or pass `--config <path>`):

```js
// dephawk.config.js
export default {
  mode: 'observe', // or 'enforce'
  authority: 'chain', // a grant is for the package it is written under

  // applied to any package not listed below
  default: { net: { connect: [] }, spawn: false, env: false },

  packages: {
    // it genuinely shells out — for itself, and for the build tool that calls it
    'image-optimizer': { spawn: true, via: ['build-tool'] },
    '@sentry/node': { net: { connect: ['*.sentry.io'] }, env: ['SENTRY_DSN'] },
    bcrypt: { native: true }, // legitimately loads a native addon
    'publish-helper': {
      env: ['NPM_TOKEN'],
      net: { connect: ['registry.npmjs.org', 'api.github.com'] },
      // the token may go to the registry and nowhere else it can reach
      flows: { 'env:NPM_TOKEN': ['registry.npmjs.org'] },
    },
  },
};
```

A policy file that cannot be used **stops the run**: nothing is executed and
the exit code is 1. That covers a file that is not there, does not parse or
throws, one that exports something other than a policy (`module.export = …`,
a named export where the default was meant), and a `mode` that is not one of
the two. A grant dephawk does not understand is dropped instead, which only
makes the run stricter. `dephawk init --force <command>` drafts the file
again without reading the old one.

- `net.connect` — allowlist of hosts. `*.sentry.io` matches the apex and any
  subdomain; an exact host matches only itself. The same list gates DNS
  resolution (`net.resolve`): a host you may connect to, you may resolve.
- `net.listen` — `true` to permit opening an inbound listener (`server.listen`,
  `dgram.bind`). Off by default; a dependency binding a port is a backdoor, so
  set it only for a package whose job is to run a server. Written as
  `net: { connect: [...], listen: true }`.
- `spawn` — `true` to permit child processes **and** worker threads.
- `native` — `true` to permit raw runtime power outside the JS sandbox: loading
  native addons (`.node` via `process.dlopen`) **and** reaching internal C++
  bindings via `process.binding`. Off by default; set it for packages like
  `bcrypt`, `sharp`.
- `eval` — `true` to permit dynamic code execution: the `vm` module,
  **WebAssembly** compile/instantiate, and opening the **`node:inspector`**
  debugger. Off by default — most dependencies should never need it. (Some
  packages ship WASM codecs; those are the ones you may need to grant.)
- `env` — `true` (any secret), `false` (no secrets), or an array of allowed
  secret var names. Non-secret vars (e.g. `NODE_ENV`) are always allowed. The
  same list gates **writes** to the handful of variables that decide how the
  process behaves — `NODE_TLS_REJECT_UNAUTHORIZED`, `NODE_OPTIONS`,
  `NODE_EXTRA_CA_CERTS`, `CI`, `DEPHAWK_*`. Every other `process.env` write is
  ordinary and never reported.
- `fs` — `{ read: [...], write: [...] }` path prefixes for sensitive paths, and
  `executable: [...]` for where the package may leave a program: make a file
  executable outside the project and outside `node_modules`. A browser
  downloader needs its cache directory there
  (`fs: { executable: ['~/.cache/ms-playwright/'] }`); a `write` grant for the
  same directory does not include it.
- `flows` — where a secret may be **sent**. Each key names a secret
  (`'env:NPM_TOKEN'`, `'file:~/.npmrc'`, `'env:*'`, `'file:*'`, `'*'`) and its
  value lists the destinations it may reach: host patterns as in `net.connect`,
  or `'stdout'`, `'stderr'`, `'pipe'`. The first key that matches decides, so
  `'env:NPM_TOKEN': []` means _nowhere_. With no matching key a flow is allowed
  to the process's own output, and to a host the package may connect to
  provided the secret is one it may read — so a package with no `flows` entry
  is never looser than its `net` and `env` rules, and listing one makes it
  tighter.

- `via` — the packages that may reach this package's grants by calling it. See
  below.

### A grant is for one package

A policy that lets `execa` spawn would otherwise let every dependency that
calls `execa` spawn — the stack names `execa`, and `execa` may. With
`authority: 'chain'`, everyone involved in a call is asked, not just the
package nearest to it:

- every other dependency on the stack, and
- the package a built-in was handed to, when it is called by somebody else
  (`require('granted').on('tick', require('fs').rmSync)` leaves no frame of
  the package that wrote it — the function itself carries whose it is).

A call is refused when one of them would have been refused on its own, unless
the grant names it in `via` or it holds the same right itself. The report shows
who reached through whom: `execa ← left-pad`.

Without `authority` (or with `'caller'`) nothing is refused for this and no
run gets louder — the same rows carry the `←`, and that is all. `dephawk init`
drafts `authority: 'chain'` and writes the `via` it observed.

What this does not follow: a granted package's _own_ function handed to a timer
or a promise by reference (`Promise.resolve(cmd).then(execa)`), and, on Node 20,
Node 22 and Bun, a built-in taken with an ES `import` rather than `require`.
Both are in [the red-team suite](docs/red-team.md) as declared gaps;
[ADR 0014](docs/adr/0014-whose-permission-a-call-needs.md) says why.

The `default` bucket applies to any package not listed **and** to calls dephawk
cannot attribute to anyone — so a deny-by-default `default` is what makes
laundered calls fail closed.

Your own application code is never flagged — dephawk watches dependencies, not you.

## How it works (and what it can't do)

At startup (`--import dephawk/register`) dephawk monkey-patches the sensitive
Node built-ins — `fs`, `http`/`https`/`fetch`, raw `net`/`tls`/`dgram` sockets,
inbound `net`/`http`/`http2` server `listen`, `dns`, `child_process`,
`worker_threads`, `process.dlopen`, `process.binding`, `vm`, `WebAssembly`,
`node:inspector`, `node:sqlite` (a database opened at a sensitive path — how the
browser-password stealers read Chrome's `Login Data`), heap snapshots and
diagnostic reports (`v8.writeHeapSnapshot`, `process.report` — they dump every
in-memory secret and env var at once), `os`, and `process.env`. Each patched
call captures a stack
trace, walks it to find the first `node_modules/<package>` frame, checks it
against your policy, and records the event. On exit it prints a summary and
writes the HTML report.

**Children stay monitored.** Monitoring reaches a process tree by inheritance
(`NODE_OPTIONS`, `DEPHAWK_*`), so a dependency could once blind dephawk for a
whole subtree by spawning with those stripped out. dephawk now puts them back
into every child it lets through, and the report notes when it had to
— `node payload.js [dephawk re-attached: NODE_OPTIONS]`. The same holds for
**worker threads**, which declined monitoring through `{ execArgv: [] }` or
`{ env: {} }` until 0.4.3, and — for `{ eval: true }` workers, which ignore
`--import` — through the `--require` form since 0.6.12. On Bun, which ignores
both for a worker, dephawk adds itself to the worker's own `preload`. On Deno
there is no way into a worker or a `deno` child: see
[Runtime support](#runtime-support). See
[`docs/adr/0006`](docs/adr/0006-re-attaching-monitoring-to-children.md).

**Deferred calls still count.** A dependency cannot shed responsibility by
scheduling a built-in instead of calling it — `setTimeout(fs.readFileSync, 0,
'~/.ssh/id_rsa')`. When the stack names nobody, the call is `(unattributed)` and
held to your **default** policy rather than treated as your own code, and
dephawk separately records where the call was scheduled so the report can still
name the package that armed it. (Before 0.3 that pattern was allowed outright,
even under `--enforce` — see
[`docs/adr/0004`](docs/adr/0004-async-attribution-and-unknown-origin.md).) The
same goes one step further: a function _made from_ a built-in
(`fs.readFileSync.bind(null, path)`, `Reflect.apply.bind(null, fs.rmSync, …)`)
remembers where it was made, whatever ends up calling it — a timer, an event,
another built-in's callback. And when nothing names anybody, on Node 24+ the
report still says which package's load the work began in:
`(unattributed · began in some-pkg)`. That is a lead, never a verdict — the
call is judged by the default policy either way. See
[`docs/adr/0012`](docs/adr/0012-functions-with-no-author.md).

**A floor under the policy.** dephawk decides per package, in JavaScript;
native code is below it. `dephawk run --harden` also turns on the runtime's own
permission system (Node 22.13+, Deno) for whatever your policy grants to no
package — child processes and workers, native addons and WASI, the inspector —
so the runtime itself refuses, whatever a dependency does to the JavaScript
around it. It is per process, your own code included (`--harden-keep spawn`
keeps what you need). Node calls its permission model a seat belt for trusted
code, not a guarantee against malicious code — so there is a third layer.

**And the kernel under that.** `dephawk run --sandbox` runs the whole process
tree inside the operating system's sandbox (`sandbox-exec` on macOS,
bubblewrap on Linux), with the rules worked out from your policy:

```
dephawk: sandboxed by the OS (sandbox-exec) — the whole process tree, your own code included:
           network  loopback, and only api.stripe.com, *.sentry.io — through dephawk's proxy, by name
           secrets  26 credential stores hidden (~/.ssh, ~/.gnupg, ~/.config/gcloud, ~/.docker, +22), and the keychain
           writes   only ~/app, /private/tmp, +1
```

Credential stores are hidden, writes are confined to the project and temp, and
the network is closed to everything but this machine and **the hosts your
policy grants** — for `dephawk guard --sandbox npm ci`, the registries and
nothing else. Those go out through a proxy dephawk runs outside the sandbox,
which connects by name and refuses the rest; a `fetch`, a raw socket, a native
addon and a spawned `curl` all meet the same answer. It holds in observe mode,
because it is not dephawk doing the refusing. dephawk still reports who tried.

```bash
dephawk guard --sandbox npm ci                            # registries only
dephawk run --sandbox --sandbox-connect api.example.com node server.js
```

| layer                            | decides          | enforced by                 | names the package |
| -------------------------------- | ---------------- | --------------------------- | ----------------- |
| dephawk policy (`--enforce`)     | per package      | JavaScript hooks in-process | yes               |
| runtime permissions (`--harden`) | per process      | the runtime, in native code | no                |
| OS sandbox (`--sandbox`)         | per process tree | the kernel                  | no                |

Each lower layer is coarser and harder to get around. What each one stops, what
it does not, and what still needs something outside the machine — TLS
inspection, seccomp, a VM — is in
[`docs/hardening.md`](docs/hardening.md).

**This is an honest threat model.** dephawk is a high-signal _tripwire and
policy layer_, not an unbreakable sandbox:

- Attribution uses stack traces, and dephawk assumes a dependency will attack
  the trace itself. Installing a hostile `Error.prepareStackTrace`, replacing
  `Error.captureStackTrace` (or the `Error` global), setting
  `stackTraceLimit = 0`, or evaluating code with a `//# sourceURL` naming
  another package — or naming a `vm` script after one — are all defeated: dephawk holds its own reference to `Error`
  taken before any dependency loads, forces V8's own formatter and frame budget
  for the duration of each capture, and refuses to attribute a call to a
  location that evaluated code declared for itself. Losing a frame another way
  (native code, freezing the `Error` globals non-configurable) no longer buys
  trust — the call is held to the default bucket — but it can still cost you the
  culprit's name. Nor does being _awaited_: V8's async frames name whoever is
  waiting on a promise, not who made the call, and are not read as callers — an
  application that writes `await dep.load()` has not vouched for what `dep`
  queues behind that promise.
- Tampering with dephawk itself is anticipated too: events are written to the
  shared sink as they happen, so removing the exit handler cannot erase them,
  _calling_ it early cannot switch the monitor off, and an inherited
  `DEPHAWK_MODE` can only make a child stricter, never looser.
- Paths are judged by what they **actually point at**: a link at a mundane name
  pointing at a secret is resolved and caught, and so is a write into a
  directory that links to one.
- Native addons and internal bindings run outside the JS sandbox: dephawk flags
  the `process.dlopen` _load_ and any `process.binding` (`process.native`), but
  what native code does afterwards is invisible.
- `eval()` and `new Function()` are language primitives and can't be patched;
  the `vm` module, `WebAssembly`, and `node:inspector` — the deliberate paths
  for staged code and debugger backdoors — are covered. Node's own bundled WASM
  (undici's `llhttp`, loaded on first `fetch`) is recognised as runtime plumbing
  and left alone, so covering WASM does not break `fetch`.
- **Seeing a secret leave has a short reach.** `data.egress` recognises a
  secret sent as it is, or in base64, base32, hex or percent-encoding. One line
  of XOR, a custom alphabet, compression, encryption or double encoding defeats
  it, and so do pieces shorter than 15 bytes interleaved with other data or
  spread over several connections. On Node it reads at the native handle under
  every socket, and above it for HTTP/2, `fetch` and `WebSocket`; on Bun and
  Deno there is no handle to hook, so it reads at the stream, and a `fetch`
  body that is a stream or a `Blob` is not read at all. A WebSocket library
  that masks its own frames (`ws`) is noise by the time it reaches a socket. A
  secret handed to a child process or written to a file is not a flow. And it
  knows only the secrets it saw arrive — the environment and credentials files
  — not one typed at a prompt or fetched from a vault. When it reports a flow
  it is right; when it is silent, the older "read a secret, then reached the
  network" finding is still there, and is all there is.
- HTTP resolves and connects internally, so one request may surface both a
  `net.resolve` and a `net.connect`; identical rows collapse in the report.
- Named imports captured before startup (`import { readFileSync } from 'fs'`)
  can slip past patching; namespace/`require` access is covered.
- `process.env` interception is best-effort; some native reads slip through.
- **The report is itself an artifact worth handling carefully.** It records what
  was touched, not contents: env var _names_ (never values), paths, hosts, and a
  spawn's full command line. Values that look like secrets are redacted
  (`--token=***`, `Bearer ***`, `ghp_***`), by name and by known token shape —
  a heuristic, so treat absolute paths, hostnames and stack frames in
  `.dephawk/report.html`, the SARIF and the job summary as sensitive anyway.

For a boundary, put the kernel under it: `--sandbox` confines the process tree
with the OS's own sandbox, set from your policy; `--harden` adds the runtime's
permissions; containers and seccomp go around both —
[`docs/hardening.md`](docs/hardening.md). dephawk's job is to make the _common_ attacks loud
and cheap to catch. That's what stops most real-world incidents. See
[`docs/adr/0002`](docs/adr/0002-attribution-strategy.md) for the full analysis.

We went looking for these rather than waiting to be told: **[Three ways out of a
runtime supply-chain monitor](docs/attacking-dephawk.md)** is the write-up of
attacking dephawk with its own threat model in hand — a one-line attribution
bypass, a writable audit log, and monitoring that could simply be declined.
That habit is now a test suite: **[the red-team matrix](docs/red-team.md)** is
79 ways around dephawk, each run inside a dependency under `--enforce` on Node,
Bun and Deno in CI, with the gaps that remain declared rather than omitted
(`npm run red-team`).

**Next to other tools.** Install firewalls, LavaMoat, the runtimes' own
permissions and kernel-level CI agents each answer a different question.
[`docs/comparison.md`](docs/comparison.md) sets dephawk beside each one: where
it does something they do not, where it is level, and where it is behind.

## Programmatic API

```ts
import { buildMonitor, resolveEnvPolicy } from 'dephawk';

const monitor = buildMonitor({ policy: resolveEnvPolicy(process.env) });
monitor.start();
// … run code …
monitor.stop();
await monitor.report();
```

Every collaborator (interceptors, reporters, attributor, clock, sink) is
overridable — compose your own.

## Runtime support

| Runtime       | How                              | Status                                                                                                                                |
| ------------- | -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| Node 20 / 22  | `dephawk run node app.js`        | the reference — full suite in CI                                                                                                      |
| **Bun** ≥ 1.2 | `dephawk run bun app.js`         | attributed, enforceable, and **Bun’s native API** (`Bun.file`, `Bun.write`, `Bun.spawn`, `Bun.$`, `Bun.serve`, `Bun.connect`) watched |
| **Deno** 2.x  | `dephawk run deno run -A app.ts` | attributed through Deno’s Node compatibility layer — **visibility, not a boundary**: see below                                        |

Use `dephawk run` rather than a bare preload on Bun. Bun’s engine
(JavaScriptCore) implements proper tail calls, so `return f()` _removes the
caller from the stack_ — and a dependency’s frame is what attribution reads.
`dephawk run` starts Bun with `BUN_JSC_useTailCalls=false`; a bare
`bun --preload dephawk/register` without it says so on startup and treats every
event as unknown origin (deny-by-default under `--enforce`) instead of trusting
whichever frame survived. Deno’s own `Deno.*` APIs (`Deno.readTextFile`,
`Deno.Command`) are not intercepted yet — `--sandbox` or Deno’s permission
flags are the guard for those.

A `deno` child is followed like a Node one: dephawk’s environment carries a
`--require` that Deno reads from `NODE_OPTIONS`, so the monitor is in the child
whether it was started with an emptied environment, through a shell, or under
another name.

On Deno two things are structurally out of reach: an ES module’s _named_
import of a `node:` built-in other than the twelve a capability is reached
through (it binds to Deno’s own function, not the object dephawk patches —
`fs`, `child_process`, `net`, `http` and the rest of those twelve are answered
per package and are covered), and workers. Put a boundary under it there —
`dephawk run --sandbox`, or Deno’s permission flags (`--harden` adds
`--deny-run` and `--deny-ffi`) — and use dephawk for who did what. The
[red-team matrix](docs/red-team.md) lists every case, per runtime.

To see what is actually hooked on the runtime in front of you — member by
member, including what that runtime does not have — ask it:

```bash
npx dephawk doctor          # this Node
npx dephawk doctor bun      # or: deno
```

## Roadmap

- [x] Shareable HTML report artifact (`.dephawk/report.html`)
- [x] Async config loading + host/path glob matching
- [x] `fs.write` coverage and `os.userInfo`/`networkInterfaces` interception
- [x] DNS (`net.resolve`), raw socket/TLS/UDP, native addon (`process.native`),
      `vm` code-eval (`code.eval`) and `worker_threads` interception
- [x] Internal bindings (`process.binding`), inbound listeners (`net.listen`),
      `WebAssembly` and `node:inspector` interception — closing the raw-runtime,
      backdoor-port, staged-WASM and debugger escape hatches
- [x] `postinstall` script guard (`dephawk guard` — catch install-time attacks
      before your code even runs)
- [x] CI gating: `--fail-on` exit codes and SARIF output for code scanning
- [x] A published GitHub Action, so adopting it in CI is two lines
- [x] `--record`/`--replay` of dependency behavior for CI diffs
- [x] Data-aware egress (`data.egress`, `flows`) — which secret left, and where
      to, read from the bytes being sent
- [x] A runtime ceiling under the policy (`dephawk run --harden`) — Node's and
      Deno's own permission systems, derived from what policy grants to nobody
- [x] An OS sandbox under the policy (`dephawk run --sandbox`) — Seatbelt and
      bubblewrap profiles worked out from what policy grants to nobody
- [x] A red-team suite in CI (`npm run red-team`) — every known way around,
      per runtime, with declared gaps
- [x] Known malware refused before the install (`guard --advisories`) — the
      open OpenSSF feed, in front of the runtime guard
- [x] Grants that cannot be borrowed (`authority: 'chain'`, `via`) — everyone
      on the stack is asked, and a built-in remembers which package it was
      handed to
- [x] Policy bootstrap (`dephawk init`) — draft a policy from an observed run,
      so enforcing does not start with a wall of hand-written denials

## Releases

Published from a tagged
[release workflow](.github/workflows/release.yml) with
[npm provenance](https://docs.npmjs.com/generating-provenance-statements), and
with no publishing credential in existence: npm trusts the repository and that
workflow file directly over OIDC, so there is no token to leak. Every tarball
carries a signed attestation tying it to the commit and the workflow run that
built it. A tool that asks you to distrust your dependencies should be checkable
itself — so check it:

```bash
npm audit signatures
```

## Security

Found a way past dephawk? Report it **privately** through
[GitHub's private vulnerability reporting](https://github.com/KirtashDev/dephawk/security/advisories/new)
— please not a public issue. A fixture package that performs the abuse and gets
past the real CLI makes a report immediately actionable; that is how most of the
bypasses fixed so far were found. What counts as in scope, what is a documented
limitation, and how fixes ship: [`SECURITY.md`](./SECURITY.md).

## Contributing

dephawk is open source so that it can be built by more than one person, and
there is room at every level:

- **No code:** run `npx dephawk run npm test` on a real project and
  [report what was noisy or wrong](https://github.com/KirtashDev/dephawk/issues/new/choose).
  Try it somewhere it has never been tried — yarn, Windows, a monorepo.
- **Security people:** [79 ways around dephawk](docs/red-team.md) are in the
  repository with their outcome. Find the 67th
  ([privately](./SECURITY.md) if it works).
- **Real-world samples:** what a published malicious package actually did,
  described so it can become a fixture.
- **Code:** the [declared gaps](docs/red-team.md#the-declared-gaps) (Deno's own
  API, Windows sandboxing, UDP) and anything labelled
  [`good first issue`](https://github.com/KirtashDev/dephawk/labels/good%20first%20issue).

[`CONTRIBUTING.md`](./CONTRIBUTING.md) has the setup, the layout and the rules
that keep a security tool trustworthy. It is maintained by one person today, so
answers are best-effort — every issue and pull request gets read.

## Support

dephawk is free, MIT-licensed and has no paid tier — that does not change. If it
caught something before it cost you an incident, you can
[buy me a coffee](https://buymeacoffee.com/kirtashDev). Entirely optional; it
buys no priority over anyone else's issue.

## License

MIT © [Alberto (KirtashDev)](https://github.com/KirtashDev)
