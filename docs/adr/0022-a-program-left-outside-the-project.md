# 22. A program left outside the project

- Status: accepted
- Date: 2026-12-26
- Builds on: [0008](0008-interceptor-surfaces-and-teardown.md),
  [0020](0020-what-the-installer-may-do.md),
  [0021](0021-settle-arguments-before-judging-them.md)

## Context

The hijacked `@ethersphere/bee-js` 13.3.0 (2026-11) fetched a Go backdoor,
wrote it into a new directory `~/.solidity/`, made it executable, and installed
a systemd unit or a LaunchAgent to start it. Run as an inert fixture under
0.17.4, everything around the drop was caught: the connection, the fetched code
run through `new Function`, the service file, the spawn. The drop itself was
not, in observe or in enforce mode:

```js
fs.writeFileSync(path.join(os.homedir(), '.solidity', 'linux_amd64'), bytes);
fs.chmodSync(path.join(os.homedir(), '.solidity', 'linux_amd64'), 0o755);
```

The fs interceptor reports a write whose path is sensitive, a persistence
location, inside another package, or dephawk's own. A new file in a new
directory is none of those, and `chmod` went through the same filter. That is
right for writes — a monitor that listed every file written would be read by
nobody — and it means the path will never give a payload away. Something else
has to.

## Decision

**What gives it away is the execute bit.** A new capability, `fs.executable`,
is reported when a call leaves a file that can be run — or changes one —
**outside the project and outside every `node_modules`**. From anything but the
user's own code it is the technique `executable-drop`.

### What counts

An execute bit reaches a file in a handful of ways, and each is judged:

| how                                                  | members                                                 |
| ---------------------------------------------------- | ------------------------------------------------------- |
| set on a file that has none                          | `chmod`, `lchmod`                                       |
| the same, on a descriptor                            | `fchmod`, `FileHandle.chmod`                            |
| given to a file as it is created                     | `open`, `writeFile`, `appendFile`, `createWriteStream`  |
| carried by a file that has one, copied or moved      | `copyFile`, `cp`, `rename`, `link` — trees leaf by leaf |
| already there: a program that exists is written into | every write above                                       |

The last row is there because a program replaced needs no `chmod`:
`~/.local/bin/tool` with a new body is a different program.

Not reported: a directory (it needs the bit to be entered), a file that is
executable already and is only `chmod`ed again, a creation mode on a file that
exists (the operating system ignores it), and anything on Windows, which has no
execute bit.

### Where

Outside the directory the process was started in, and outside any path with a
`node_modules` segment. Those two are where executables are made all day for
good reasons: `esbuild` marking its own binary, a build writing `dist/cli.js`.
Everywhere else — the home directory, a cache, the temp directory — is where a
dropper puts what it is about to start.

- The project is the working directory **when the interceptor was built**. A
  later `process.chdir()` does not move it.
- A process started in `/`, in the home directory, or above it has no project:
  running a command from `~` does not make `~/.solidity` part of one.
- Where a path _is_ follows links, as `chmod` and `open` do: a link in the
  project to a file outside it is outside. What the path is _called_ in the
  report stays what the caller called it whenever that already says "outside",
  because a grant is written the same way and a home directory reached through
  a link (`/var` on macOS) would never match its own real path.

### Descriptors

`fd = openSync(p, 'w'); fchmodSync(fd, 0o755)` is one line longer than `chmod`
and has no path in it. Leaving it out, like the rest of the descriptor surface,
would have made the whole check a formality.

So `open`, `openSync` and `fs.promises.open` remember the path each descriptor
was opened with — whatever it was opened for: `fchmod` works on a descriptor
opened to read. A descriptor number is reused the moment it is closed, so the
memory is a claim and not a fact: at `fchmod` it is checked against the file
the descriptor is open on now (same device and inode), and on Linux
`/proc/self/fd` is asked when it does not hold. A descriptor that cannot be
placed at all — it did not come from `fs` — is reported as
`(descriptor N, path unknown)`, which no rule can exempt and no grant matches.

`FileHandle` is not exported, and there is no instance until a file is opened.
Its `chmod` is patched on the class the first time a handle is seen, in a
promise reaction registered before the caller can register one.

### A capability of its own, not a kind of write

A technique is derived from `(capability, detail, origin)`, and an `fs.write`
detail must stay a bare path: the engine matches it against the sensitivity
rules and the write allowlists. A marker in the detail would have to be
stripped in every one of those places, and the one missed would be a sensitive
write that no longer looks sensitive.

A separate capability keeps the detail a path and gives the permission its own
name:

```js
packages: {
  playwright: { fs: { executable: ['~/.cache/ms-playwright/'] } },
}
```

`fs.write` for the same directory does not include it. Being allowed to write
somewhere is not being allowed to leave programs there.

### Who is told

Every package, browser downloaders included. Playwright, Puppeteer and Cypress
do exactly what bee-js did, into a cache directory, and exempting cache
directories would hand the same exemption to anyone who writes there. They are
reported, the gloss says that they exist, and the grant above is one line.

The user's own code is not a finding: tests and build scripts make executables
in the temp directory as a matter of course. The call is recorded and counted
among the ordinary ones.

The package manager, in its own process and with only its own code on the
stack ([0020](0020-what-the-installer-may-do.md)), may do it where it unpacks:
`node_modules` — which is never reported anyway — and its own store. pnpm's
store holds every file of every package with its execute bit, so the profile
now knows a store named with `--store-dir`, with `npm_config_store_dir`, and
the `.pnpm-store` pnpm makes at the top of a volume. A store named in the
project's own `.npmrc` is a place the project chose, and is left to be granted.

## Consequences

- The bee-js drop is a row in observe mode and a refusal in enforce, by all
  four routes; nothing is left executable. `test/e2e/executable-drop.e2e.test.ts`,
  the block in `fs.interceptor.test.ts`, and four red-team cases that hold on
  Node, Bun and Deno.
- **Under `--enforce`, a dependency that downloads a program to a cache now
  needs a grant.** It already needed one to connect and, usually, to spawn.
  `dephawk init` drafts it, flagged for review.
- Cost. A `chmod` pays an integer test unless it asks for an execute bit. A
  write outside the project pays one `stat`; the path resolution it needs is
  shared with the check the write already had. Every `open` stores one map
  entry.
- An install with npm or pnpm reports nothing new. Checked with a cold cache
  against `esbuild`, `typescript`, `husky` and `fs-extra`, and with pnpm's
  store in each of the places above.

## What this does not cover

- **A payload that needs no execute bit.** `python3 file`, `node file`,
  `sh file` — bee-js started its backdoor from a `.run.py`. Running it is a
  spawn, which is always reported; leaving it is not.
- **A program unpacked by another program.** `tar -x`, `unzip`, `curl -o` and
  `chmod` from a shell are one spawn row each. What they write is theirs, and
  `--sandbox` is what confines it.
- **A link to a program.** `symlink(node_modules/pkg/payload, ~/bin/x)` leaves
  a name, not a file.
- **Bun's and Deno's own file APIs.** `node:fs` is covered on all three
  runtimes; `Bun.write` with a mode and `Deno.chmod` are not.
- **A project the attacker chose.** A child started with another working
  directory has that directory as its project. Starting it is a spawn.

## Alternatives considered

- **A marker in the `fs.write` detail** (`… [executable]`), as a detached spawn
  has. Rejected for the reason above: an `fs.write` detail is matched as a path
  in too many places.
- **Report every write outside the project.** Catches the drop and buries it:
  caches, temp files, logs.
- **Exempt known cache directories.** An exemption by path is an exemption for
  whoever writes to that path.
- **Leave descriptors out and say so.** The honest version of a check that one
  extra line defeats.
