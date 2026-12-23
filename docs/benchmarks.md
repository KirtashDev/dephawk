# Overhead

What attaching dephawk costs a process, measured — and how to measure it
yourself.

```bash
npm run build
npm run bench                      # every runtime on PATH
npm run bench -- --runtimes node   # just one
npm run bench -- --json bench.json # a machine-readable copy
```

`scripts/bench.mjs` runs the same workload bare and under dephawk, from a
throwaway project with a real `node_modules/<package>` — because the expensive
part of dephawk is attribution, and a call made by a dependency takes a
different path from one made by your own code. Two monitored variants are
measured: **standalone** (`--import dephawk/register`, events kept in memory)
and **guard sink** (what `dephawk run` / `guard` set up — every event streamed
to the shared file as it happens).

## What it measured

Apple M-series, macOS, 2026-12-23, with all 21 interceptors installed. The
machine was not idle, so each figure is the better of two runs: read these as
orders of magnitude, and re-run on yours before quoting them.

| metric                | Node 24.19        | Bun 1.4           | Deno 2.9          |
| --------------------- | ----------------- | ----------------- | ----------------- |
| cold start            | 26 ms → 86 ms     | 9 ms → 42 ms      | 30 ms → 53 ms     |
| `fs.read`, mundane    | 13.1 µs → 46.9 µs | 12.1 µs → 27.6 µs | 13.8 µs → 30.7 µs |
| `fs.exists`           | 765 ns → 768 ns   | 644 ns → 646 ns   | 734 ns → 697 ns   |
| `env` read, mundane   | 177 ns → 273 ns   | 3 ns → 54 ns      | 233 ns → 308 ns   |
| `env` read, recorded  | 180 ns → 24.2 µs  | 10 ns → 8.2 µs    | 273 ns → 80.0 µs  |
| `promise.then`        | 89 ns → 141 ns    | 69 ns → 169 ns    | 80 ns → 124 ns    |
| `setImmediate`        | 13.7 µs → 13.5 µs | 0.7 µs → 0.8 µs   | 1.1 µs → 1.1 µs   |
| HTTP loopback request | 180 µs → 252 µs   | 139 µs → 201 µs   | 222 µs → 387 µs   |
| socket write, 64 B    | 1.5 µs → 2.0 µs   | 2.3 µs → 3.1 µs   | 1.4 µs → 1.6 µs   |
| socket write, 64 KiB  | 20 µs → 43 µs     | 16 µs → 27 µs     | 24 µs → 35 µs     |
| …the same as a string | 26 µs → 88 µs     | 14 µs → 40 µs     | 29 µs → 76 µs     |
| heap used             | 5.4 MB → 11.1 MB  | 11 MB → 16 MB     | 7.4 MB → 12.5 MB  |

Bare → standalone. The guard sink adds a synchronous append per recorded event
(about 5 µs on Node) and nothing to a call that records nothing.

**Memory.** dephawk holds about 6 MB of JavaScript heap on every runtime: its
bundle, the built-ins it keeps, and the fingerprint index. Resident memory is
harder to pin to it — the workload's own 64 KiB buffers move RSS by more than
dephawk does on Node (177 MB bare, 169 MB monitored in one run; 206 and 183 in
the next) — while Bun and Deno showed 40–60 MB more with dephawk attached, most
of it the runtime's Node compatibility layer being loaded when it otherwise
would not be.

## Reading it

**Cold start is the number that matters under `guard`.** An install spawns a
Node process per lifecycle script, and each pays it. Most of the 60 ms on Node
is loading: dephawk's own bundle and the dozen built-ins it has to hold before
anything else runs. Loading them lazily would be faster and would reopen the
bypass class 0.6.13 closed — a built-in that a dependency reaches before
dephawk has patched it — so it stays eager.

**A mundane file read costs ~35 µs on macOS, and that is a `realpath`.** A path
that looks harmless can be a symlink to a secret, so every read is resolved
before it is judged. On macOS that walk is slow (one `lstat` per path
component); on Linux it is several times cheaper. Caching it is the obvious
fix and is deliberately not done: a cached "this directory is real" survives
the directory being swapped for a symlink afterwards, which turns a
microsecond-wide race into a reliable bypass. A build that reads 20,000 files
through a dependency pays well under a second for this.

**A recorded call is ~25 µs, and about half of that is the stack.** Capturing
and formatting the stack is what attribution is made of; the rest —
attributing, redacting, building the event — is remembered for inputs already
seen, which took a third off the figure before it. A dependency does not record
thousands of events in a healthy run: only sensitive paths, secret-shaped
variables, network, spawn and the like are recorded at all.

**An outbound write costs about half a nanosecond per byte.** Every write to a
socket is scanned for the secrets the process holds
([ADR 0009](adr/0009-secret-fingerprints-and-flows.md)). The scan tests one
4-byte block in nine against a bitmap and reads the rest only where a block is
known, so unrelated data is mostly skipped: ~30 µs for a 64 KiB buffer, ~70 µs
for a 64 KiB string, whose code units cost more to reach than bytes. The first
version hashed every byte and cost 330 µs for the same buffer; the row above is
what made that visible. A gigabyte upload pays roughly half a second. The
figure grows with the number of secrets registered — the bitmap fills — and was
measured with one secret-shaped variable in the environment; a CI job with
thirty behaves the same, one with thousands of credential files read does not.

**Everything else is in the noise or close to it.** A mundane `process.env`
read is one proxy trap. `promise.then` pays a `WeakSet` lookup per callback.
Timers pay nothing measurable.

Deno's recorded-call figure is much higher than the others; its stack capture
through the Node compatibility layer is slower. It has not been investigated.

**A dependency's `require` of a built-in is ~12 µs** (0.6 µs bare), for the
twelve modules a capability is reached through: a short stack is read to see
which package is asking, so that it can be handed its own copy
([ADR 0014](adr/0014-whose-permission-a-call-needs.md)). It is paid once per
module per built-in, since modules keep what they require — a synthetic
project of 600 packages each requiring three of them started 42 ms slower
(Node 24). A `require` inside a function that runs per request pays it per
request; hoist it.

## What this does not measure

A real program. The workload is a loop over single calls, which is the right
way to see a per-call cost and the wrong way to predict a wall-clock time: an
install is dominated by the network and by process spawns, not by any of the
rows above. Measure your own command with and without `dephawk run` before
drawing a conclusion about it.
