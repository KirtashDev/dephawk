# 18. A feed made from behaviour

- Status: accepted (experimental)
- Date: 2026-12-23
- Builds on: [0016](0016-an-os-sandbox-set-from-the-policy.md),
  [0017](0017-egress-by-host-under-the-sandbox.md)

## Context

`--advisories` ([0015](0015-known-malware-before-the-install.md)) refuses what
OSV lists as malware. OSV is public and it is late: a malicious version is
listed after somebody found it, wrote it up and had it merged. The install
firewalls dephawk is compared with are ahead of that because they run their
own detection and their own analysts. That gap is not closed by code in the
client — the client only asks.

What dephawk does have is the other half of such a pipeline: it can run a
package and say, by name, what it did. `dephawk x` already does that for one
package, on the user's machine, with the user's environment, under the
JavaScript monitor only.

## Decision

**Run the package where there is nothing to lose, let it show its hand, and
judge what was seen.** `dephawk feed`.

- **Detonation** (`composition/detonate.ts`) installs and then imports a
  package inside the OS sandbox. The real home directory is hidden _whole_
  (`SandboxInputs.hide`), with only dephawk's own files and a per-user runtime
  left readable (`reveal`). `HOME` is a decoy directory holding credentials
  generated for that run — an npm token, an SSH key, cloud keys, shaped like
  the real thing and opening nothing. The environment is built from nothing:
  the caller's variables are not passed on. Writes land only in the run's
  directory; the machine's temporary directories are not writable.
- **The monitor observes and the kernel enforces.** A payload stopped at its
  first call shows one call. In `observe` mode it reads the decoy, tries to
  send it, tries to persist — and each step is an event. The sandbox is what
  makes that safe to allow.
- **The network** is closed. During the install the registry is reachable
  through the egress proxy of ADR 0017; during the import nothing is. What a
  shell script tried (`curl … | sh`) is in the proxy's record even though no
  JavaScript ran.
- **The verdict** (`domain/detonation.ts`) is a pure function of the events,
  the proxy's attempts and the package's lifecycle scripts. `malicious` is
  kept for moves with no innocent version — a credential _file_ read followed
  by the network, a CI workflow or an agent's instructions written, a cloud
  metadata endpoint, a publish, a wipe. Things a real package sometimes does
  (reading `.npmrc`, a secret variable then an API, an old-style git hook) are
  `suspicious`: for a person. `quiet` is nothing seen. `unknown` is an install
  that did not finish. Every technique dephawk recognises has a weight in one
  table, so adding a technique means deciding it.
- **Whose call it was is decided by where the code is, not what it is
  called.** The package manager's own calls are dropped by stack: every frame
  in npm's own tree, outside the run's directories. A tarball that bundles a
  `node_modules/pacote`, or a script that has npm's `graceful-fs` do its
  writing, has a frame that is not npm's and is kept. A script with no file
  (`node -e`) is the package's.
- **The registry** (`domain/registry-feed.ts`, `adapters/registry`) is read
  through its public change feed. A changed package is detonated when its
  newest version, by publish time, is inside the window. Names from the feed
  are checked against npm's own rules before one becomes a URL or a command.
- **A package from the registry needs `--disposable`.** See below.

## Consequences

- A stealer published a minute ago can be caught with no name on any list,
  because the thing checked is what it does.
- It is a honeypot, and honeypots are evaded: by waiting longer than the run,
  by acting only when a particular function is called, by recognising the
  sandbox (the decoy `USER`, the empty home, the closed network). So `quiet`
  is written as "nothing seen" everywhere, and never "clean".
- The sandbox is not a virtual machine. On macOS loopback stays open, so a
  service listening on the machine can be spoken to; a process that detaches
  outlives the run, still confined; the monitor's own log is writable by what
  it watches. That is acceptable for one's own package and not for a stranger's
  on a laptop — hence `--disposable`, which is the user saying the machine is
  thrown away. Nothing checks it.
- This is the engine of a feed, not a feed. Running it continuously over the
  registry, keeping the results, and having someone look at `suspicious`
  before anything is published under a package's name is a service with a
  cost, and is not in this repository.
- `malicious` about a real package is a claim about someone. The output is a
  record with its evidence, for a person to confirm.

## Alternatives considered

- **Static rules over the tarball.** Cheaper, and what most scanners do.
  Obfuscation is aimed squarely at it, and dephawk has no parser; behaviour is
  what it already sees.
- **`enforce` mode during detonation.** Safer on paper, but the sandbox
  already holds the line, and a blocked first step hides the rest.
- **A container or VM per detonation.** The right isolation for a service, and
  where `--disposable` points. Not something a zero-dependency CLI can bring
  with it.
- **Detonating everything in `--advisories`.** Too slow for an install, and it
  would run unknown code on the machine being protected.
