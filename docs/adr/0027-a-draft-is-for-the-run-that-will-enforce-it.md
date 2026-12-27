# 27. A draft is for the run that will enforce it

- Status: accepted
- Date: 2026-12-27
- Changes: one line of [0019](0019-the-installers-own-work-set-apart.md)
- Builds on: [0020](0020-what-the-installer-may-do.md),
  [0022](0022-a-program-left-outside-the-project.md)

## Context

`dephawk init <command>` watches a run and writes the policy that would have
let it pass. It wrote down everything that was refused, exactly as it was
seen. Drafting from a real install — `dephawk init npm install puppeteer` —
showed two ways in which that is not the policy anyone needs.

**It was about npm.** The draft was 654 KB. 2,513 of its lines were
`graceful-fs` writing the files npm unpacked; more were `@npmcli/config`
reading `.npmrc` and `@npmcli/agent` reaching the registry. One entry was
about a dependency of the project. Since [ADR 0020](0020-what-the-installer-may-do.md)
none of those rules is consulted: `guard` and `run` let the package manager
do its own work, in its own process, with no rule. ADR 0019 said "`init`
always has every call", and was written before that.

**It was about one version.** The entry that mattered granted
`@puppeteer/browsers` eighteen paths under
`~/.cache/puppeteer/chrome/mac_arm-160.0.8195.19/`. The next Chrome is in
another directory, and the policy refuses the package it was drafted for.

## Decision

**1. `init` recognises the package manager, as `guard` and `run` do.** The
process tree is given the installer's profile, so what the package manager may
do anyway is allowed during the drafting run and is not drafted. `init` says
how many calls that was. `--strict-installer` drafts them as before, for a
run that will use the same flag. The profile is the one `guard` gets (without
the project's own scripts), so what only `run` allows is still drafted and
one file serves both.

**2. A program's path is granted above its version.** In an `fs.executable`
grant, the path is cut at its first directory whose name has a version in it —
dotted numbers (`mac_arm-160.0.8195.19`, `v22.4.0`, `3.12`), or a number of
three digits or more that ends the name (`chromium-1260`) — and what is
written is everything that begins that way:

```js
fs: {
  executable: ['~/.cache/puppeteer/chrome/mac_arm-*'];
}
```

Every file under it is that one line, and the observation beside it says how
many files it stands for, which versions were seen, and that it is wider than
what was seen.

It is not cut when that would leave too little: what stands before the `*`
has to have two names of its own — directories, or a directory and the start
of the versioned one. `~/.cache/app/*` and `/opt/tool-*` are grants;
`~/.cache/*`, `/tmp/*` and `~/*` are not, and those paths are written as they
were seen. So is a path whose only version is in the file's own name: its
directory is everybody's.

## Consequences

- The Puppeteer draft is 2 KB, about one package, and installs the next
  browser version under `--enforce`. Playwright's is the same size.
- A draft is wider than the run for one kind of grant. `fs.executable` was
  already listed for review at the top of the file; the comment beside the
  grant is where the widening is said.
- A draft made with an older dephawk keeps working: its rules about npm are
  not consulted, and its exact paths are still paths.
- `arm64`, `x86_64` and `win32` are not versions: the digits are part of a
  word, or too few.

## Considered and rejected

- **Grant the common directory of everything a package made executable.**
  With one browser installed that directory is the versioned one; with two
  programs in different places it is the home directory.
- **Grant the directory above the versioned one** (`~/.cache/puppeteer/chrome/`).
  Right for a version-only name, and `~/.local/share/` for
  `~/.local/share/tool-1.2.3/` — everybody's directory again. The prefix keeps
  the name.
- **Do the same for `fs.read` and `fs.write`.** Those are recorded for
  sensitive paths only, which are named after what they are, not after a
  version. Nothing seen so far needs it.
- **Leave npm's rules in and fold them.** They would still be rules nobody
  consults, in a file whose value is that somebody reads it.

## Not covered

- A version in the middle of a name followed by more (`tool-1260-arm`), or
  one with fewer than three digits and no dot, is not recognised; the path is
  written as seen.
- Bun and a `sh -c "npm ci"` are not recognised as the package manager by
  `init`, as they are not by `guard`.
