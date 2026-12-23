# 16. An OS sandbox, set from the policy

- Status: accepted
- Date: 2026-12-23
- Amends: [0013](0013-a-runtime-ceiling-under-the-policy.md)

## Context

ADR 0013 put the runtime's permission system under the policy and declined to
build a sandbox: "a different product, with a different failure mode when it is
wrong". Two things have changed that judgement.

**The runtime layer is not a boundary, by its authors' own account.** Node's
documentation says the permission model "does not provide security guarantees
in the presence of malicious code": it is a seat belt for trusted code, and its
listed limits include already-open file descriptors and symbolic links. dephawk
described `--harden` as the runtime "refusing in native code" — true of where
the check runs, and more than Node promises about what it withstands.

**Every gap the red-team suite declares has the same shape.** A granted
package's own function scheduled by reference; a built-in taken by `import` on
a runtime without loader hooks; native code; a spawned program that is not
JavaScript. Each is a route to a file or a socket that dephawk's hooks do not
sit on. A kernel sandbox does not care about the route.

What stopped it being built was the configuration, not the mechanism: a sandbox
profile is a second policy to write and keep in step. But dephawk already has
the policy.

## Decision

`dephawk run --sandbox` and `dephawk guard --sandbox` run the monitored command
inside the operating system's sandbox, with a profile **derived from the
policy** by the same rule as 0013: what the policy grants to nobody is taken
away from the whole process tree.

| class   | closed unless                                                 |
| ------- | ------------------------------------------------------------- |
| secrets | some package's `fs.read` reaches that store; `--sandbox-read` |
| network | some package has `net.connect`; an install; `--sandbox-keep`  |
| writes  | some package's `fs.write` names the place; `--sandbox-write`  |

- **Secrets are a list, reads are not an allowlist.** The credential stores
  under the home directory, and the agents that act with the user's keys
  (`ssh-agent`, the Docker socket, the keyring bus, the macOS keychain
  service), are hidden. Everything else stays readable. An allowlist of reads
  breaks every program differently and would be turned off; a list of where
  credentials live breaks almost nothing and removes what an attacker came
  for.
- **Writes are an allowlist.** The project, temporary directories, and for an
  install the package managers' caches. Persistence — a shell profile, a launch
  agent, a binary on `PATH` — is always somewhere else.
- **The network is all or loopback.** Neither tool filters by hostname. Once a
  package is granted a host, the network is open at this layer and the host is
  dephawk's to check. This is said in the notice, with the package that opened
  it.
- **dephawk's own files are read-only**: the policy file and the `--replay`
  baseline, though they sit in the writable project. The in-process guard for
  those (0.7.5, 0.6.9) is now backed by one a spawned `sh` cannot get around.
- **Two tools, one plan.** A pure function (`planSandbox`) turns policy and
  paths into a plan; one adapter renders it as a Seatbelt profile, another as a
  bubblewrap command line. Neither is a dependency: both are programs already
  on the machine, started as the parent of the monitored command.
- **It never falls back.** If the sandbox cannot be made, the command is not
  run. A run the user asked to be confined does not go ahead unconfined with a
  warning nobody reads.
- **Opt-in.** It changes what the program can do, application code included.

## Consequences

- The declared gaps of the red-team suite are still gaps in _attribution and
  per-package policy_; under `--sandbox` they are no longer routes to a
  credential store, the network, or a persistent write. The e2e suite runs a
  program that reads a secret through a dependency, through a symlink and
  through `cat`, in observe mode, and asserts all three fail.
- A grant now has a second meaning. `fs: { read: ['~/.aws/'] }` for one
  package leaves `~/.aws` readable by the whole process at the kernel layer.
  The notice says so; the per-package rule is unchanged above it.
- macOS and Linux behave differently in one place: with the network closed,
  macOS can still reach services on the machine's loopback; a Linux sandbox has
  a loopback of its own.
- Linux needs bubblewrap and unprivileged user namespaces, which some
  distributions and most containers restrict. Where it cannot run, `--sandbox`
  says why and stops; `--harden` and a container remain.
- `sandbox-exec` is marked deprecated by Apple. It is what is there, and what
  other tools in the same position use; if it goes, `--sandbox` on macOS stops
  with an explanation.

## Not done

- **Per-host network rules at the kernel layer.** Needs a proxy in the path,
  which means handling the traffic. Left to an egress proxy outside.
- **Landlock, seccomp, Windows.** Landlock would remove the bubblewrap
  dependency on Linux but needs a native call dephawk has no way to make
  without an addon; seccomp filters are per-architecture; Windows has no
  equivalent that an unprivileged process can apply to its children.
- **Hiding secrets in the project** (`.env`). They are not at fixed paths, and
  the application reads them. dephawk's per-package rules cover them.
- **`dephawk x` and the MCP server.** Both run code the user has not vetted and
  would benefit; both install first, so they need the install shape of the
  plan. Next.
