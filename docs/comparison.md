# dephawk and the tools next to it

Written December 2026, from each tool's public documentation — not from
running them side by side. Where a statement is about dephawk it links to the
test that asserts it. Where it is about another tool it links to that tool's
own words, and it may have changed since.

There is no single best tool here. They answer different questions, and the
honest version of "better" is a list: where dephawk does something the other
does not, where it is level, and where it is behind.

## The four kinds of tool

| kind                           | examples                                         | the question it answers                    | when            | names the package | holds against native code |
| ------------------------------ | ------------------------------------------------ | ------------------------------------------ | --------------- | ----------------- | ------------------------- |
| install firewall               | Socket Firewall, Aikido Safe Chain, Datadog SCFW | is this package on a list of known malware | before download | yes               | not applicable            |
| per-package policy, in process | **dephawk**, LavaMoat, Sandworm Guard            | may this package do this                   | while it runs   | yes               | no                        |
| runtime permissions            | `node --permission`, Deno's flags                | may this process do this                   | while it runs   | no                | partly                    |
| kernel, in CI                  | StepSecurity Harden-Runner                       | may this job talk to this host             | while it runs   | no                | yes                       |

Until 0.17 dephawk was only the second row. It now reaches into the other
three: `--advisories` for the first, `--harden` for the third, `--sandbox` for
the fourth. It does each of those more simply than the specialist does. What
it adds is that they are one policy and one report, and that every refusal
comes with the name of the package that asked.

## Install firewalls — Socket Firewall, Aikido Safe Chain, Datadog SCFW

They sit between the package manager and the registry and refuse a package
their feed lists as malicious, before it is downloaded.

|                                             | install firewalls                                  | dephawk                                                                                                                             |
| ------------------------------------------- | -------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| refuses known malware before the install    | yes — their own feeds, updated by their analysts   | yes, with `--advisories`: the OpenSSF malicious-packages advisories through OSV ([e2e](../test/e2e/advisories.e2e.test.ts))         |
| works with no lockfile                      | yes — they see what is resolved as it is requested | only afterwards: what the install added is checked once it has run                                                                  |
| minimum package age                         | Safe Chain does                                    | no — left to `npm --before`, pnpm's `minimumReleaseAge`                                                                             |
| a package nobody has reported yet           | not seen                                           | watched while it installs and when it runs: this is what dephawk is for                                                             |
| what an install script can reach            | everything the user can                            | with `--sandbox`, not the credential stores, and nothing outside the project and caches ([e2e](../test/e2e/os-sandbox.e2e.test.ts)) |
| sends your dependency list to a third party | yes                                                | only with `--advisories`; private-registry packages and named scopes are never sent                                                 |

**Ahead:** everything after the download. A firewall's job ends when the
package is allowed through.
**Behind:** the feed. OpenSSF's is open and shared; a vendor's own analysts
will list some packages sooner. And a proxy sees an install with no lockfile
before it happens; dephawk sees it after.
**Use both** if you already have one: they do not overlap much.

## LavaMoat

The closest in intent: a policy per package, enforced while the program runs.
LavaMoat runs each package in its own SES compartment, which receives only the
globals and built-in modules its policy lists.

|                                                       | LavaMoat                                                   | dephawk                                                                                                                                                                                                 |
| ----------------------------------------------------- | ---------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| how a package is confined                             | by construction: it is never handed what it is not granted | by attribution: the call is traced to a package and judged                                                                                                                                              |
| a package using another's grant                       | not possible — it has no reference to borrow               | refused under `authority: 'chain'`: everyone on the stack is asked, and a built-in remembers which package it was handed to. On Node 24, 11 of 12 cases hold; one is declared ([red team](red-team.md)) |
| tampering with shared intrinsics (`Array.prototype`…) | frozen by SES lockdown                                     | not addressed                                                                                                                                                                                           |
| grain of a grant                                      | a module or a global (`fs`, `fetch`)                       | a path, a host, an environment variable, a secret and where it may be sent                                                                                                                              |
| change to the application                             | runs under its own loader; packages that break are patched | none: `--import`, and an observe mode to start in                                                                                                                                                       |
| Bun, Deno                                             | no                                                         | yes, with declared gaps                                                                                                                                                                                 |
| child processes and workers                           | outside it                                                 | followed and re-attached, Deno children included                                                                                                                                                        |
| native code, a spawned binary                         | outside it                                                 | outside the policy too — but under `--sandbox` the kernel refuses the file or the socket anyway                                                                                                         |

**Ahead:** grain, runtimes, no change to the application, and a kernel layer
under the policy.
**Behind:** the model. Confinement by construction is stronger than
attribution, and SES protects the intrinsics dephawk leaves alone. One
borrowing route — a granted package's own function handed to a scheduler by
reference — is closed in LavaMoat and declared open in dephawk.

## Sandworm Guard

The same idea as dephawk — intercept the APIs, permissions per module. From its
npm page it is at an early stage. dephawk covers three runtimes and publishes
73 red-team cases with their outcome on each; there is nothing comparable to
set those against.

## Runtime permissions — `node --permission`, Deno's flags

|                        | the runtime's own                                                                                                                                   | dephawk                                                                                                                                                                              |
| ---------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| who it decides for     | the process                                                                                                                                         | the package, and under it (`--harden`, `--sandbox`) the process                                                                                                                      |
| against malicious code | Node: no guarantee, by its own documentation — existing file descriptors and symbolic links are listed limits. Deno: a real sandbox for the process | `--sandbox` is the kernel's: a symlink to a secret is refused like the secret ([e2e](../test/e2e/os-sandbox.e2e.test.ts))                                                            |
| a spawned program      | Node: allowed or not, then unconfined. Deno: likewise                                                                                               | inside the same sandbox                                                                                                                                                              |
| network by host        | Deno: `--allow-net=<hosts>`, for the process. Node: all or nothing                                                                                  | per package in the policy; under `--sandbox`, the union of those hosts for the whole tree, spawned programs and native code included ([e2e](../test/e2e/sandbox-egress.e2e.test.ts)) |
| says which dependency  | no                                                                                                                                                  | yes                                                                                                                                                                                  |

**Ahead:** the package's name, and a layer that holds where Node says its own
does not.
**Behind:** nothing on this table since `--sandbox` went by host — with one
difference in kind: Deno checks the host inside the runtime, so it sees every
call Deno makes; dephawk's kernel layer sees connections, through a proxy that
judges names, and does not carry UDP.

## Harden-Runner

An agent on the CI runner that watches the job at the kernel and can restrict
which hosts it reaches.

|                                             | Harden-Runner                           | dephawk                                                                                                                                      |
| ------------------------------------------- | --------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| where it runs                               | GitHub Actions runners                  | anywhere Node runs: a laptop, any CI                                                                                                         |
| network by host, enforced below the process | yes                                     | yes — the kernel closes the network, and a proxy outside the sandbox passes only the hosts the policy grants; for an install, its registries |
| how the list of hosts is made               | learned from earlier runs, then written | already there: the policy's `net.connect`, plus the registries the install is configured with                                                |
| sees inside TLS                             | optionally, on its paid tier            | no                                                                                                                                           |
| DNS and UDP exfiltration                    | DNS is monitored                        | no name resolves inside the sandbox and no UDP leaves it; neither is inspected                                                               |
| credential stores hidden from the job       | not its job                             | yes, by the kernel                                                                                                                           |
| writes confined                             | detects changes to source files         | confined to the project and temp                                                                                                             |
| says which dependency                       | no — which step of the workflow         | yes                                                                                                                                          |
| baseline of normal behaviour                | yes, across runs                        | `--record` / `--replay`, per repository                                                                                                      |

**Ahead:** attribution, the developer's machine, credentials out of reach.
**Behind:** it is a proxy on names, not an agent in the kernel: it does not
look inside TLS, so a granted host that fronts many tenants is a way out, and
a program that neither is JavaScript nor honours `HTTPS_PROXY` is cut off
rather than filtered. Harden-Runner also correlates each connection with the
workflow step and keeps the history in a service; dephawk prints a summary and
stops there.

## Where dephawk is still weaker than all of them

- **It is one person's project.** No analysts behind a feed, no audit, a
  fraction of the adoption.
- **Its policy layer is in the process it judges.** That is what lets it name
  a package and what stops it being a boundary. `--sandbox` is the boundary,
  and it does not know about packages.
- **Deno is visibility.** `Deno.*` is not hooked and workers are not reached.
- **Windows has no sandbox.**

## Sources

- Socket Firewall — <https://docs.socket.dev/docs/socket-firewall-overview>
- Aikido Safe Chain — <https://github.com/AikidoSec/safe-chain>
- Datadog Supply Chain Firewall — <https://docs.datadoghq.com/security/code_security/software_composition_analysis/supply_chain_firewall/>
- LavaMoat — <https://lavamoat.github.io/about/runtime-environment/>
- Sandworm Guard — <https://npmjs.com/package/@sandworm/guard>
- StepSecurity Harden-Runner — <https://docs.stepsecurity.io/github-actions/harden-runner>
- Node.js permission model — <https://nodejs.org/api/permissions.html>
- Deno security — <https://docs.deno.com/runtime/fundamentals/security>
- OpenSSF malicious-packages — <https://github.com/ossf/malicious-packages>
