# 21. Settle an argument before judging it

- Status: accepted
- Date: 2026-12-26
- Builds on: [0008](0008-interceptor-surfaces-and-teardown.md)

## Context

Node's security release of 2026-12-09 fixed CVE-2026-143946 in its own
permission model: the fast paths of `fs.readFile()` and `fs.writeFile()` copied
a `Buffer` path twice, checked the first copy and opened the second, so a path
that changed in between was allowed as one file and opened as another.

dephawk does the same kind of thing one layer up — look at an argument, decide,
call the built-in — so the same question was asked of it: **is the argument
that is checked the argument that is used?**

It was not. An interceptor read the caller's object, and then handed that
object to Node, which read it again. Nothing made the two reads agree, and a
dependency controls every way an object answers. Reproduced under `--enforce`
on Node 20, 22 and 24, by a package the policy granted nothing:

| what was passed                                          | what dephawk saw   | what Node did                 |
| -------------------------------------------------------- | ------------------ | ----------------------------- |
| a `Buffer` path with its own `toString`                  | a harmless path    | read `~/.npmrc`               |
| the same, to `writeFileSync`                             | a harmless path    | wrote `~/.bashrc`             |
| an object with `href`/`protocol`/`pathname`, not a `URL` | not a path at all  | read it as a `file:` URL      |
| a `URL` whose `pathname` getter answers twice            | the first answer   | opened the second             |
| `socket.connect([decoy])`, `host` set on the array       | the decoy element  | connected to the array's host |
| connect options whose `host` getter answers three times  | an allowed host    | connected to another          |
| a spawn argument list with a getter at index 0           | `echo shown`       | ran something else            |
| a spawn argument that is an object                       | nothing (dropped)  | ran its `toString()`          |
| a child `env` value that is an object                    | monitoring present | started the child without it  |

None of them left a row in the report. One thread, no timing, no native code.

## Decision

**An interceptor settles what it is about to judge, judges the settled value,
and passes the settled value on.** Settling means reading the argument once
into something its caller can no longer change. The built-in never sees the
caller's object where a settled one exists.

`src/adapters/interceptors/settle.ts` holds the ways to do it, by what the
argument is for:

- **A path** (`settlePath`). A string or a descriptor is already settled. Bytes
  become a private copy taken from the array's own storage, which runs none of
  its code and takes shared memory out of reach of another thread. Anything
  Node would read as a `file:` URL — a `URL`, or any object with an `href`,
  which is all Node asks of one — becomes the path _string_, converted once by
  Node's own `fileURLToPath`; if that throws, the call fails with that error
  and the object is not passed on. An object with no `href` anywhere on its
  prototype chain, and no proxy on that chain, carries no path and is left
  alone: that is what a `FileHandle` is.
- **A list** (`settleList`, `settleStrings`). A fresh array, each element read
  once; for a command's arguments, each turned into the string the child would
  be given.
- **Options** (`settleBag`). Every property the object has _or inherits_, read
  once and stored as plain data on an object with no prototype. Inherited ones
  are included because a getter changes its answer as easily from a prototype
  — `Object.prototype` among them — as from the object. Enumerability is kept,
  so `for…in` visits what it would have.
- **`http` options** (`settleOwn`) are copied the way `http.request` copies
  them itself — own enumerable properties — so nothing becomes an option that
  was not one.
- **A `URL` that must stay a `URL`** (`settleUrl`, `genuineHref`). The address
  is read through the class's own getter, which refuses look-alikes and
  proxies and cannot be shadowed by a property on the object. A clean `URL` is
  left alone; one that has been written on is replaced by a clean one.

Shape is decided the way Node decides it. `Socket.prototype.connect` treats an
array as already-normalised arguments only when it carries a private symbol;
dephawk takes that symbol from `net._normalizeArgs` and applies the same test,
and reads any other array as the options object Node will read it as.

Everything `settle.ts` calls is captured when the module loads, before any
dependency runs. A check that went through `Buffer.prototype.toString` or
`Reflect.ownKeys` as they are at call time could be answered by whoever
replaced them.

Applied to: every path argument of `fs` and `fs.promises`; the argument list,
options, `env`, `stdio`, `execArgv` and `envPairs` of every `child_process`
entry point and of `ChildProcess.prototype.spawn`; `Socket.prototype.connect`;
`http`/`https` `request` and `get`; `fetch`; `WebSocket`; `new Worker`;
`dns.setServers`.

## Consequences

- The cases above are refused, or do what the report says they did. Each is a
  test: `test/adapters/interceptors/settle.test.ts`, a block in each
  interceptor's own tests (19 of which fail with the interceptors as they
  were), `test/e2e/settled-arguments.e2e.test.ts` through the CLI, and three
  red-team cases that run on Node, Bun and Deno.
- **The built-in is given a copy.** Where dephawk has to change an argument —
  putting monitoring back into a child's environment — it changes its copy.
  The caller's object is no longer edited; one test asserted that it was.
- A `URL` or look-alike in a path position reaches `fs` as a string. That is
  the conversion Node would have made, made earlier.
- An options object arrives as a plain object without a prototype. Node reads
  options by name and does not care; code that received the caller's own object
  back would notice, and none of the patched entry points give it back.
- Cost: for a string path, three type tests. For options, one pass over a
  handful of keys, on calls that already capture a stack.

## What this does not cover

- **`listen`, `process.dlopen`, `vm`.** Their detail can still differ from what
  runs when the argument is an object that answers twice. Each is granted as a
  whole (`net.listen`, `native`, `eval` are booleans), so nothing is allowed
  that the policy refuses; the report line can be wrong. Not settled yet.
- **A replaced global.** `settle.ts` captures what it calls, but `URL` itself,
  or `Object.prototype` getters Node reads internally, can be replaced by a
  dependency for everyone. That is tampering with the runtime, which
  [`--harden`](../hardening.md) is for.
- **Bun's and Deno's own APIs** (`Bun.file`, `Deno.readFile`, …) take paths of
  their own kinds and have not been audited for this. The three red-team cases
  hold there for `node:fs` and `node:net`.
- **Arguments read after the call returns.** A stream handed in `stdio`, a
  `lookup` function, an `AbortSignal`: these are kept by reference because they
  are behaviour, not data, and what they do later is theirs.

## Alternatives considered

- **Read once, then compare after the call.** Detects a change instead of
  preventing it, and only after the file has been opened.
- **Freeze the caller's object.** Does nothing to a getter or a proxy, and
  changes an object that is not dephawk's.
- **Reject anything that is not a plain string or `Buffer`.** Simple, and
  breaks every program that passes a `URL` to `fs` or `http`.
- **Deep-copy every argument generically.** An argument's role decides what a
  copy means: a `Buffer` is a path in one position and megabytes of file
  content in the next, and a stream cannot be copied at all.
