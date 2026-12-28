# Contributing to dephawk

dephawk is open source so that it can be more than one person's view of the
problem. It was started and is maintained by [Alberto
(KirtashDev)](https://github.com/KirtashDev), and it is meant to be built with
whoever wants to take part: users, people who break things for a living, people
who know a runtime or an operating system better than I do.

One honest note on pace: there is no team and no support rota yet, so I answer
when I can, not on a schedule. Every issue and pull request does get read.

## Where to start

You do not need to know the codebase for the first three.

- **Run it on a real project and say what was noisy or wrong.**
  `npx dephawk run npm test`, then open
  [an issue](https://github.com/KirtashDev/dephawk/issues/new/choose) with the
  rows that should not be there. This is the thing one maintainer can least do
  alone, and it decides what gets fixed next.
- **Try a setup that has never been tried.** `guard --enforce` has been run
  against real npm and pnpm, and never against **yarn**. CI runs on Linux only:
  **Windows** and **macOS** results are worth an issue, pass or fail.
  Global installs (`npm install -g`) under `--enforce` are not covered.
- **Send a real-world attack.** A description of what a published package
  actually did — which API, which path, which host — is worth more than a
  feature request. There is an issue template for it.
- **Find a way past it.** The [red-team matrix](docs/red-team.md) is 79 attempts
  with their outcome. A 67th that holds is a test; one that does not is a
  security report — see [`SECURITY.md`](./SECURITY.md) for how to send it
  privately. Either way it ends up in the matrix with your name on the commit.
- **Close a declared gap.** They are listed, with the reason each is open:
  `Deno.*` is not hooked and Deno workers are not reached
  ([red team, "The declared gaps"](docs/red-team.md#the-declared-gaps)),
  Windows has no OS sandbox, the egress proxy does not carry UDP
  ([`docs/comparison.md`](docs/comparison.md)).
- **Write code.** Issues labelled
  [`good first issue`](https://github.com/KirtashDev/dephawk/labels/good%20first%20issue)
  and [`help wanted`](https://github.com/KirtashDev/dephawk/labels/help%20wanted)
  are scoped to be picked up without asking first. For anything larger than a
  bug fix, open an issue before writing code, so neither of us discovers a
  disagreement about the design at review time.

Design decisions are written down as they are made, in
[`docs/adr/`](docs/adr/): if you disagree with one, that is a good issue too.

If dephawk saved you an incident, you can also [buy me a
coffee](https://buymeacoffee.com/kirtashDev). Entirely optional, and it buys no
priority over anyone else's issue.

## Setup

```bash
npm install
npm run build
npm test
```

Node **>= 20** is required.

## Project layout

dephawk uses hexagonal architecture (see [`docs/adr/0001`](docs/adr/0001-hexagonal-architecture.md)).
The dependency rule points inward: `adapters → application → domain`.

```
src/
  domain/        pure logic (no Node). policy engine, sensitivity, types
  application/   Monitor orchestrator + ports (interfaces)
  adapters/      the only place that touches Node built-ins
    interceptors/  one adapter per capability
    reporting/     console + HTML reporters
    config/        policy loading
  composition/   the wiring (composition root)
  register.ts    the --import entrypoint
  cli.ts         the `dephawk run` / `dephawk guard` CLI
action.yml       the GitHub Action (composite; must stay at the repo root)
action/run.sh    its body, so the logic is readable and runnable outside Actions
```

## The rules that keep this trustworthy

- **Zero runtime dependencies.** `dependencies` stays empty. It's a security
  tool; the whole install must be auditable.
- **No Node in domain/application.** Those layers must never import `node:*`.
  If you need I/O, put it behind a port and implement it in an adapter.
- **Everything typed.** `strict` + `noUncheckedIndexedAccess` +
  `exactOptionalPropertyTypes`. `any` is allowed only inside adapters, at the
  monkey-patch boundary, and must be localised.
- **Honest threat model.** Never describe dephawk as a sandbox or claim total
  isolation. It's a tripwire + policy layer.

## Adding a new interceptor

1. Write a behaviour fixture test first (`test/adapters/interceptors/…`): prove
   it catches the abuse **and** ignores legitimate use. Stub real network/spawn
   so tests never open sockets or start processes.
2. Implement a `CapabilityInterceptor` in `src/adapters/interceptors/`. Use the
   shared `support.ts` helpers (`patchMethod`, `captureStack`, `report`,
   `restorer`). Restore originals on `dispose`.
3. Register it in `src/adapters/interceptors/index.ts`. Nothing in the core
   changes.
4. Run `node dist/cli.js doctor` (and `doctor bun` / `doctor deno` if you have
   them). Anything hooked through `patchMethod` is listed for you; a hook
   installed another way — a proxy, a replaced class, a reassigned global —
   needs one `noteSurface(id, isStillInPlace)` call, or the health check cannot
   see it.
5. Run `npm run bench` before and after if the hook sits on a path a
   dependency calls in a loop. See [`docs/benchmarks.md`](docs/benchmarks.md).

Three rules an interceptor must not break (see
[`docs/adr/0008`](docs/adr/0008-interceptor-surfaces-and-teardown.md) and
[`0021`](docs/adr/0021-settle-arguments-before-judging-them.md)):

- **Settle an argument before you look at it, and pass the settled one on.**
  If you read `options.host` and then hand `options` to the built-in, Node
  reads it again, and a getter, a proxy or a `toString` can answer differently
  the second time. `settle.ts` has `settlePath`, `settleList`, `settleStrings`
  and `settleBag`; the first line of a wrapper replaces what it is about to
  judge. Test it with an argument that changes between reads.

- The `Disposable` that `install` returns is the only way to take the hooks
  out. Never hang it — or anything that calls it — on a `process` listener, a
  global, or an export: whatever a monitored program can reach, a dependency
  can call.
- Decide whether a call is worth reporting **before** capturing a stack. The
  capture is about half the cost of a recorded call; the common, mundane case
  should not pay for it.

## Changing the GitHub Action

`action.yml`'s inputs are a public API: renaming one breaks other people's
workflows silently. The `action` job in CI runs the action against the build from
the current commit (via the `bin` input), which is the only test that covers the
YAML and the shell — run it by pushing, and keep it green. Reasoning behind the
defaults is in
[`docs/adr/0007`](docs/adr/0007-a-published-github-action.md).

Two notes on releasing it:

- **The Marketplace is deliberately unused.** Listing the action there means
  accepting the GitHub Developer Agreement, whose §9(c) makes the developer
  indemnify GitHub for loss or disclosure of data caused by their product —
  which is precisely the failure mode of a tool that reads a report full of
  secrets. `uses: KirtashDev/dephawk@v0.6.0` works without it, so there is
  nothing lost. (It would be a checkbox on the release in the web UI, which
  `gh release create` cannot set anyway.)
- **The floating tag.** `v0` points at the newest release and the README tells
  people to use it, so **move it by hand after every release** or they keep
  running the action body from an old commit:

  ```bash
  git tag -f v0 v0.6.3 && git push origin v0 --force
  ```

  The release workflow deliberately triggers on `v*.*.*`, so moving `v0` never
  attempts a publish. At 1.0, cut a **new** `v1` tag rather than moving `v0`
  onto it: `action/run.sh` turns a major tag into the npm range of the same
  major (`@v0` → `dephawk@0`), so `v0` users stay on 0.x by design — that is the
  whole point of it, and it is covered by
  `test/e2e/action-version.e2e.test.ts`.

The action does not pin a dephawk version — it derives one from its own
reference — so there is nothing to bump here when you release.

`server.json` is the entry in the [MCP Registry](https://registry.modelcontextprotocol.io)
for `dephawk mcp`. `npm version` rewrites its version (the `version` script),
and `test/registry-entry.test.ts` fails when it and `package.json` differ.
Registering a release there is a separate step, by hand and after npm has the
package: `mcp-publisher login github`, then `mcp-publisher publish`, with the
maintainer's own GitHub account. The registry reads `mcpName` from the package
on npm, so a release that npm does not have yet cannot be registered.

## How work lands on `main`

Trunk-based, not GitFlow. There is one long-lived branch — `main` — and it is
always releasable. No `develop`, no `release/*`, no `hotfix/*`: those exist to
coordinate several supported versions and several people, and this project has
one of each. A release here is a tag on `main`.

```bash
git switch -c feat/intercept-something   # feat/ fix/ docs/ chore/ test/ refactor/
# …work, commit…
git push -u origin feat/intercept-something
gh pr create --fill
```

Branches are short-lived and squash-merged, so `main`'s history is one commit
per change and stays linear. GitHub deletes the branch on merge.

**`main` is protected, and the protection applies to the maintainer too.** Both
CI legs (Node 20 and Node 22) must pass before anything merges, force-pushes and
deletions are refused, and there is no admin bypass. That last part is a
security control rather than etiquette: releases publish to npm from a tag via
OIDC with no stored credential, so an admin bypass would leave a one-command
path from a stolen laptop to a malicious version on every user's machine. Going
through a pull request costs about thirty seconds — reviews are not required, so
you can merge your own once CI is green — and it leaves a reviewable trail.

## Before you push

```bash
npm run typecheck
npm run lint
npm run format:check
npm run build
npm run test:coverage
```

Run **all five**. `format:check` (prettier) is a separate gate from `lint`
(eslint) and is not covered by it — the release workflow runs it, and it is the
easiest one to forget and have a release fail on.

Coverage must stay ≥ 90% in `domain` and `application`. Commit messages follow
[Conventional Commits](https://www.conventionalcommits.org/).

## Safety of test/demo attack samples

Attack samples must **simulate**, never exfiltrate: use fake filenames,
non-resolvable `.invalid` hosts, and env reads that go nowhere. See
`examples/demo/node_modules/sneaky-dependency` for the pattern.
