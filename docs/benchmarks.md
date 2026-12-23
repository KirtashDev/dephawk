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

Apple M-series, macOS, 2026-12-23. One machine, one run: read these as orders
of magnitude, and re-run on yours before quoting them.

| metric                | Node 24.19        | Bun 1.4           | Deno 2.9          |
| --------------------- | ----------------- | ----------------- | ----------------- |
| cold start            | 26 ms → 87 ms     | 10 ms → 37 ms     | 32 ms → 49 ms     |
| `fs.read`, mundane    | 13.0 µs → 48.2 µs | 12.6 µs → 31.6 µs | 14.0 µs → 34.6 µs |
| `fs.exists`           | 761 ns → 800 ns   | 653 ns → 702 ns   | 729 ns → 868 ns   |
| `env` read, mundane   | 176 ns → 290 ns   | 3 ns → 92 ns      | 230 ns → 462 ns   |
| `env` read, recorded  | 169 ns → 21.0 µs  | 13 ns → 8.3 µs    | 268 ns → 77.7 µs  |
| `promise.then`        | 91 ns → 129 ns    | 71 ns → 176 ns    | 73 ns → 450 ns    |
| `setImmediate`        | 13.6 µs → 14.4 µs | 0.9 µs → 0.6 µs   | 1.1 µs → 1.4 µs   |
| HTTP loopback request | 176 µs → 251 µs   | 147 µs → 362 µs   | 197 µs → 728 µs   |
| socket write, 64 B    | 1.2 µs → 1.8 µs   | 3.5 µs → 4.4 µs   | 1.5 µs → 1.6 µs   |
| socket write, 64 KiB  | 19 µs → 48 µs     | 24 µs → 37 µs     | 24 µs → 38 µs     |
| …the same as a string | 26 µs → 94 µs     | 18 µs → 53 µs     | 29 µs → 85 µs     |
| RSS                   | 71 MB → 94 MB     | 53 MB → 85 MB     | 76 MB → 132 MB    |

Bare → standalone. The guard sink adds a synchronous append per recorded event
(about 7 µs on Node) and nothing to a call that records nothing.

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

**A recorded call is ~20 µs, and about half of that is the stack.** Capturing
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

## What this does not measure

A real program. The workload is a loop over single calls, which is the right
way to see a per-call cost and the wrong way to predict a wall-clock time: an
install is dominated by the network and by process spawns, not by any of the
rows above. Measure your own command with and without `dephawk run` before
drawing a conclusion about it.
