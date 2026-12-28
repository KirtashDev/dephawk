# Threat watch

What was reported about npm and Node supply-chain attacks each time somebody
looked, and what dephawk said when the reported behaviour was run under it.

Every entry is checked the same way: the behaviour a write-up describes is
rewritten as an inert fixture (made-up names, `.invalid` and TEST-NET hosts, a
scratch `HOME`), run under the current build in observe and enforce mode, and
judged from the output. No reported package is ever downloaded or run. A
write-up that does not say what the code did is recorded as such and not
guessed at.

Earlier rounds are [`threat-recon-2026-08.md`](threat-recon-2026-08.md) and
[`threat-recon-2026-11.md`](threat-recon-2026-11.md).

## 2026-12-28 — window 2026-12-24 to 2026-12-28

Checked against 0.19.2. Released as 0.20.0. Four write-ups dated 18 to 21
December are here too: the previous round did not have them.

### `bk-aem-tools` and `ati-scrolls-popups` — 2026-12-27

[`@usaa-grp-payments-web-experience/bk-aem-tools`](https://github.com/advisories/GHSA-f8v9-c5w5-8f26)
(MAL-2026-22379) and
[`ati-scrolls-popups`](https://github.com/advisories/GHSA-wm36-fvp3-grhg)
(MAL-2026-22361). On `require`, the username, the hostname, the name of the
working directory and the time are joined into one name under the author's
domain and passed to `dns.resolve4`. Module and method names are spelled in
character codes, and `os` and `dns` come from `module.constructor._load`.

The disguise made no difference: the lookup was a row, attributed to the
package, and refused under enforce. What the row did not say is that the name
_was_ the message. Since 0.20.0 the report does: "host identity sent in a DNS
name" (`test/e2e/host-beacon.e2e.test.ts`,
`test/domain/host-identity.test.ts`).

**Not named:** a beacon with only one of hostname and username, or with both
in base32, base64 or encrypted. The lookup is still a row, and still refused.

### Fake `@tsconfig/strictest` in agent skills — 2026-12-21

[SafeDep](https://safedep.io/blog/malicious-agent-skills-skills-sh-infostealer).
A skill tells the coding agent to run a script; the script imports a committed
`node_modules` copy of a package that is only JSON in real life. The copy
inflates a blob and runs it with `runInThisContext`.

| step                                          | dephawk 0.19.2                                |
| --------------------------------------------- | --------------------------------------------- |
| `vm.runInThisContext` of the inflated code    | listed, attributed; refused, chain stops here |
| fetches a relay list from `*.surge.sh`        | listed, refused; named since 0.20.0           |
| posts to `*.trycloudflare.com`                | named `dead-drop-c2`; refused                 |
| **overwrites its own loader with decoy code** | **no event**                                  |
| **writes a `.exe` under `%LOCALAPPDATA%`**    | **no event** (Windows has no execute bit)     |

The rows after the first were checked with `eval` granted to the package.

**Still not caught:** the last two, which are issues
[114](https://github.com/KirtashDev/dephawk/issues/114) and
[115](https://github.com/KirtashDev/dephawk/issues/115).

### Pull requests that robbed preview builds — 2026-12-19 and 2026-12-20

[SafeDep, first wave](https://safedep.io/blog/fork-pull-request-secret-theft-gemini-cli-supabase)
and [second](https://safedep.io/blog/fork-pull-request-attack-returns-trpc-chakra-ui-genesis).
A pull request pointed a build command, and later a `postinstall`, at a script
that read the environment, `.npmrc`, `.git-credentials` and `/proc/1/mem` of
the build agent, queried `169.254.169.254`, and posted the result to `ntfy.sh`
or `webhook.site`.

Run as a dependency, every step is listed and refused; `ntfy.sh` was the one
destination without a name (`test/domain/threat.test.ts`,
`test/domain/sensitivity.test.ts`).

**Declared limit:** in the attack the script was the _project's own_, changed
by the pull request. dephawk trusts the project's own code, and would not have
stopped it.

### CryRaster and JSCeal — 2026-12-18

[CryRaster](https://safedep.io/blog/raster-svg-npm-svg-dropper) (SafeDep) is an
npm kit that hides a Windows installer in an SVG;
[JSCeal](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-18-JSCeal-loader-activity.txt)
(Unit 42) is not npm, but runs its payload in a signed `node.exe` with the
loader preloaded through `NODE_OPTIONS`. Both run V8 bytecode.

The moves that are JavaScript were run as a dependency: V8 bytecode through
`vm.Script`, a replaced `Module._extensions['.js']`, a native addon, a UDP
beacon, a `Run` key, a scheduled task. All were listed and refused. The logon
script (`UserInitMprLogonScript`) was refused but not named, and now is.
The fixture sets the registry through `reg.exe`; the real payload is native
code calling Windows itself, which an in-process monitor cannot see.

### Install beacons and lifecycle probes — 2026-12-24 to 2026-12-27

- [`@shvmkj/shipsy-child-canary`](https://github.com/advisories/GHSA-g87w-x76r-54vq)
  and eight more (six `mtsso-*`, `oa-skill`, `ip-simple-helper`): one HTTP
  request from `postinstall`. An unlisted host, so a row and a refusal.
- [`grayswan-forge-debug-utils`](https://github.com/advisories/GHSA-8q9j-6cc6-cp69)
  and [`sophia-ctf-probe-7f3c`](https://github.com/advisories/GHSA-9x4v-2x99-mx7c):
  `env`, `find /` and `grep -r` over the whole disk. The first is a shell
  script in `package.json`, which only `guard --sandbox` confines.

These were not run again: they are the case the existing `guard` tests cover.

### Out of reach

- **WhatsApp libraries that follow a channel** (`@rixxcodexyz/baileys` and seven
  others): the package uses the connection it was installed to
  make. dephawk sees the host, not what is said to it.
- **Open Mercato** ([StepSecurity](https://www.stepsecurity.io/blog/open-mercato-ci-incident-maintainer-account-ci-secrets-npm),
  2026-12-27): workflows that printed secrets to public logs. No package was
  involved.
- **`vega-player-demos`**: runs in a browser.

### Reported without behaviour

`epismo` 1.42.0, `magpie-privacy-jp`, `@rudyrustam/cobalt`,
`oh-my-gigabytes-win32-x64`, `@gcss/win32-x64`, `@tfnb666/taffy-ver`,
`dsh-plugin-realtime-agent`, `dsh-whaley`, `@vantaloom/plugin-conversations`:
the advisories say "malware" and no more.

## 2026-12-26 — window 2026-11-09 to 2026-12-26

Checked against 0.17.3. Released as 0.17.4.

### Node.js security release, 2026-12-09 — the same bug, one layer up

[nodejs.org](https://nodejs.org/en/blog/vulnerability/december-2026-security-releases).
Seventeen CVEs; two are about checks that look at one thing and act on another.

- **CVE-2026-143946** — the permission model checked a `Buffer` path on one
  copy and opened another.
- **CVE-2026-123873** — `v8.setHeapSnapshotNearHeapLimit()` writes a heap
  snapshot outside `--allow-fs-write`.

The second was already covered: the call is reported as a memory dump and
refused under enforce (`process-memory.interceptor.ts`).

The first is not a bug in dephawk's code, but it is a question dephawk had not
been asked, so it was: **is the argument that is checked the argument that is
used?** It was not. Nine ways of making the two differ worked under `--enforce`
on Node 20, 22 and 24 — reading `~/.npmrc`, writing `~/.bashrc`, reaching a
host the policy did not allow, running a command other than the one reported —
none of them in the report. This is the main result of the round. The table,
the fix and what it does not cover are in
[ADR 0021](adr/0021-settle-arguments-before-judging-them.md).

Tests: `test/adapters/interceptors/settle.test.ts`,
`test/e2e/settled-arguments.e2e.test.ts`, red-team cases `path-bytes-lying`,
`path-url-lookalike`, `connect-decoy-array`.

### `@ethersphere/bee-js` 13.3.0 — 2026-11-09

[Socket](https://socket.dev/blog/bee-js-compromise). A hijacked release whose
`postinstall` fetched code from the attacker's server and ran it with
`new Function`; later stages read a wallet key, dropped a Go backdoor in
`~/.solidity/`, installed a systemd unit or a LaunchAgent, and read their
server's address from an Ethereum contract through public RPC gateways.

| step                                                                      | dephawk 0.17.3                       |
| ------------------------------------------------------------------------- | ------------------------------------ |
| `postinstall` connects to the attacker's host                             | listed; refused under enforce        |
| the fetched body runs through `new Function`, reads `~/.npmrc`            | attributed to the package; refused   |
| reads `config.yaml` and `keys/swarm.key` of the desktop app               | listed as sensitive reads; refused   |
| writes `~/.config/systemd/user/…service`, `~/Library/LaunchAgents/…plist` | named `service-persistence`; refused |
| connects to `rpc.ankr.com`, `cloudflare-eth.com`                          | named `dead-drop-c2`; refused        |
| runs `python3 ~/.solidity/.run.py`, `xattr -d com.apple.quarantine`       | listed as spawns; refused            |
| **writes a binary to `~/.solidity/` and makes it executable**             | **no event, in either mode**         |

That last row was closed the same day, in 0.18.0: see below.

Under enforce the chain stops at its first step. In observe mode every step
but the last is in the report.

**Was not caught in 0.17.4:** dropping an executable outside the project. A
write to an ordinary path is not reported, and `chmod +x` on it was not either.
It needed a decision first — the same thing is what Playwright and Puppeteer do
when they download a browser — and the decision was to report it for everyone
and let a downloader be granted its cache directory.

**Since 0.18.0** it is the technique `executable-drop`, a capability of its own
(`fs.executable`): `chmod`, `fchmod` on a descriptor, a creation mode, a copy
of a file that is executable already, or writing into a program that is there,
anywhere outside the project and outside `node_modules`. Refused under enforce
by every one of those routes, with nothing left executable
([ADR 0022](adr/0022-a-program-left-outside-the-project.md),
`test/e2e/executable-drop.e2e.test.ts`, four red-team cases).

Still not caught, and declared: a payload that needs no execute bit
(`python3 ~/.solidity/.run.py` is a spawn row, the file is not a row), and a
program unpacked by a spawned `tar` or `unzip`.

Not dephawk's to see: the Go backdoor itself, once started, is a native
process. `--sandbox` confines it; the JavaScript monitor does not.

### `test-forge-utils-helper` (MAL-2026-22230) — 2026-12-22

[Advisory](https://o3.security/malware/npm/test-forge-utils-helper). A
`postinstall` that runs `type package.json` and posts the output to
`requestcatcher.com`.

The spawn and the connection were both listed and both refused under enforce.
The connection was not _named_: request catchers were not among the dead-drop
hosts. They are now, with the interactsh and Burp Collaborator domains that the
same kind of probe uses, for connections and for DNS lookups
(`test/domain/threat.test.ts`).

### wfx CI secret stealer — 2026-11-12

[OX Security](https://www.ox.security/blog/thousands-of-github-accounts-hijacked-with-wfx-loot-ci-secret-stealing-malware-via-github-actions-npm/).
Stolen GitHub tokens were used to commit a stealer into repositories: in 771
of them through an npm `postinstall` hook, in 7,309 through a workflow. The
stealer is a 1,500-line shell script that sends to a bare IP over HTTP and,
later, to Telegram.

Both destinations are listed and refused; Telegram is named `dead-drop-c2`.
What the write-up does not say is how the hook starts the script, or what the
script reads, so the fixture stops there.

**Declared limit, unchanged:** a shell script is not JavaScript. Under
`dephawk guard` its start is one spawn row; what it then reads is invisible to
an in-process monitor. `guard --sandbox` is the answer for lifecycle scripts
that are not Node, and the hook here lives in the _project's own_
`package.json`, which no dependency scanner looks at.

### GCP service-account tokens from a `postinstall` — 2026-11-25

Several packages flagged that day fetched
`metadata.google.internal/…/service-accounts/default/token` at install time.
Named `cloud-metadata` and refused. Already covered.

### Node.js `JSON.parse` memory corruption (CVE-2026-143945) — 2026-12-17

[Aikido](https://www.aikido.dev/blog/nodejs-json-parse-rce-cve-2026-143945).
Malformed, deeply nested JSON corrupts memory in V8 on Node 26.0–26.15.0 before
the `SyntaxError` is thrown. Fixed in 26.15.1.

Out of reach. dephawk is JavaScript inside the process; code that runs by
corrupting that process's memory is underneath it. The answer is the Node
upgrade. Node 20, 22 and 24 are not affected.

### A package written to talk to AI reviewers

[Socket](https://socket.dev/blog/npm-package-uses-prompt-injection-and-token-flooding-to-disrupt-ai-malware-scanners)
(June 2026, outside the window, read because it bears on `dephawk mcp`).
`shai_hulululud` carried instructions for a language model in comments, and 3.5
million tokens of filler.

dephawk reads behaviour, not source, so comments never reach it. But what it
hands an AI agent through `dephawk mcp` does quote the package: a command line
is the package's own text. Results now begin by saying so, and a detail longer
than 600 characters is cut (`test/adapters/mcp/server.test.ts`).

### Reported without behaviour

- 37 packages with internal-looking names, 2026-12-21/22
  ([write-up](https://dev.to/libsentra/37-malicious-npm-packages-a-supply-chain-alert-1jpi)):
  no names, no mechanism.
- 11 packages disclosed in nine minutes, 2026-12-16
  ([write-up](https://portal.vyprsec.ai/stories/npm-11-malicious-packages-disclosed-in-9-minute-critical-burst)):
  names only.

Nothing to reproduce in either.
