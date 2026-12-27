# 25. What the runtime finishes later is its caller's

- Status: accepted
- Date: 2026-12-27
- Builds on: [0004](0004-async-attribution-and-unknown-origin.md),
  [0012](0012-functions-with-no-author.md),
  [0021](0021-settle-arguments-before-judging-them.md),
  [0022](0022-a-program-left-outside-the-project.md)

## Context

Two things in `node:fs` are asked for in one call and done in another.

- **A file stream.** `fs.createWriteStream(path, { mode })` returns at once.
  The file is opened a tick later, by the stream, from inside the runtime.
- **A whole tree.** `fs.rm(dir, { recursive: true })` and `fs.cp` return at
  once. Node walks the tree with its own JavaScript, an entry at a time, from
  I/O callbacks.

On Node — and for streams on Bun — the second half is done through the same
`fs` members a package calls: the stream calls `fs.open`, the walk calls
`fs.unlink` and `fs.rmdir`. So it arrived at the interceptor as a call of its
own, with nothing on the stack but the runtime, and was judged as nobody's.

Found by running Playwright and Puppeteer under dephawk, to see what
[`fs.executable`](0022-a-program-left-outside-the-project.md) did with two
real browser downloaders:

1. **A package granted a file was refused it.** Playwright unpacks its browser
   through streams created with a mode. Each file was reported twice: once by
   `playwright-core`, when the stream was made, and once by nobody, when it
   opened. Under `--enforce` with `fs.executable` granted to `playwright-core`
   the first was allowed and the second refused: the download could not be
   allowed at all. Not only programs: a read stream of a granted `~/.npmrc`
   was refused the same way, and had been since streams were first judged.
2. **Deleting a directory ended the process.** Puppeteer deletes the browser's
   temporary profile when the browser closes. The profile is nobody's
   business; `Login Data` inside it has a password store's name. Node's walk
   called `fs.unlink` on it, nobody was on the stack, the default policy
   refused it — from inside an I/O callback, where a refusal is an uncaught
   exception. The page had loaded, the result was printed, and the process
   exited 1.
3. **On Deno, the stream's second half was not seen at all.** There a stream
   opens its file without `fs.open`. That was harmless for
   `createReadStream`, judged when called. But `new fs.ReadStream(path)` was
   not judged when called — the class was never patched; on Node and Bun the
   open underneath caught it — and neither was a stream whose `path` was
   changed between being made and opening. Under `--enforce` with nothing
   granted, a dependency read `~/.npmrc`, wrote `~/.ssh/authorized_keys` and
   left a program in the home directory, with no row in the report.

## Decision

The second half is its caller's act, and is treated as one.

### Streams

- **Made by class or by function, judged the same.** `fs.ReadStream` and
  `fs.WriteStream` (and their older names) are replaced by proxies that judge
  a construction as `createReadStream` / `createWriteStream` is judged, with
  the caller on the stack. A proxy and not a subclass, so the rest holds:
  `instanceof`, calling the class without `new`, extending it, and applying it
  to an object of one's own, which is how graceful-fs builds its streams. The
  prototype's `constructor` is the proxy too.
- **The open is judged when it happens.** `_construct` is where a stream opens
  its file on all three runtimes, and it is looked up on the stream each
  time, so it is patched on both prototypes. On Node and Bun the open goes on
  to `fs.open`, which judges the path, the flags and the mode it is actually
  given. On Deno the same judgement is made in `_construct`, from the
  stream's own fields. The fields are public and writable, so the judgement
  made when the stream was created cannot stand in for this one.
- **It is explained by whoever made the stream.** If making the stream was
  reported, the stack of that report is kept with the stream and offered as
  the explanation for whatever its open reports — synchronously, for that one
  call, the way a function with no author is explained by where it was made
  ([ADR 0012](0012-functions-with-no-author.md)).
- **It is not reported twice.** What a stream was allowed when it was made —
  capability and path — is not asked again when it opens. Anything else is: a
  different path, flags that now write, a mode that now creates a program.

What is kept is kept on the stream (a `WeakMap`), for one open. Nothing
follows the stream's later life.

### Trees

- **The walk runs as the caller's.** A recursive `rm` or `cp` that the runtime
  will finish later is started inside the caller's scheduling context, with
  the caller's stack: what the walk reports is attributed to the package that
  asked, the way a timer's callback is
  ([ADR 0004](0004-async-attribution-and-unknown-origin.md)). The caller's own
  callback is run outside that context again.
- **Removing an entry of a directory being deleted is that delete.** A delete
  is judged where it is called, on the directory. While it runs, `unlink` and
  `rmdir` of entries inside that directory are not judged again. This is what
  every other form already did: `rmSync` since it moved to native code, and
  all of `rm` on Bun and Deno, never showed their entries at all.
- **Only removing.** A write, a link or a rename inside the directory while it
  is being deleted is judged as before. A copy gets no such exemption either:
  it takes a `filter`, the caller's own function, run on every entry.

## Consequences

- Under `--enforce`, a file granted to a package can be read or written by it
  through a stream, and a browser can be downloaded by the package granted
  `fs.executable` for its cache.
- Deleting a directory never ends the process from inside the runtime. A
  directory that is itself worth reporting (`~/.ssh`, a home directory) is
  reported and refused where `rm` is called, as before.
- In `observe`, a stream is one row and names its package. The rows that said
  `(unattributed)` for the same file are gone, and so are the rows for the
  entries of a deleted directory on Node.
- On Deno, `new fs.ReadStream(secret)` and a stream whose path was swapped are
  refused. Two red-team cases: `read-stream-class`,
  `read-stream-path-swapped`.
- A recursive delete or copy that is finished later captures one stack when
  it is called. Streams capture nothing they did not capture before.

## Considered and rejected

- **Judge the stream only when it is made.** The open would trust fields that
  anyone holding the stream can write. On Node the open underneath was the
  only thing that caught a swapped path; removing it would have opened on
  Node what was open on Deno.
- **Judge the stream only when it opens.** The caller is gone by then. Every
  stream would be nobody's.
- **Recognise the runtime's calls by their stack** (`node:internal/fs/streams`,
  `node:internal/fs/rimraf`). A frame's file name is text a dependency can
  produce (`//# sourceURL`); what is trusted here is an object the
  interceptor made and a context it entered, not a name it read.
- **Attribute a delete's entries to the caller and judge each.** A package
  would need a grant for every file its own temporary directory might hold,
  by a name with a random part in it — and the refusal would still be thrown
  inside the runtime's callback.
- **Exempt every write inside a directory being deleted.** Wider than what the
  walk does, and a way to write a file with a name that matters while a delete
  of its parent is in flight.

## Not covered

- **A stream nobody was told about.** If making it reported nothing — an
  ordinary file — no stack was captured. If its path is then changed to one
  that matters, the open is judged, and refused by the default policy, but
  names nobody.
- **A refusal when a stream opens is an `error` event**, as every failure to
  open is. A stream with no `error` listener ends the process, as it would on
  a missing file.
- **On Deno, a stream's fields are read once here and once by Deno.** An
  accessor that answers differently the second time is not settled the way
  call arguments are ([ADR 0021](0021-settle-arguments-before-judging-them.md)).
  Deno's own API (`Deno.readTextFile`, `Deno.open`) is not hooked at all and
  is the shorter way round; see the declared gaps in `docs/red-team.md`.
- **A copy's entries are reported more than once** on Node: when `cp` is
  called, for each destination, and again by the walk. They carry the same
  package now.
- **`fs.promises` file handles.** `handle.createReadStream()` opens nothing:
  the file was opened, and judged, by `fs.promises.open`.
