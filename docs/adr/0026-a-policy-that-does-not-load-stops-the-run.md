# 26. A policy that does not load stops the run

- Status: accepted
- Date: 2026-12-27
- Changes: one consequence of [0003](0003-async-config-loading.md)

## Context

[ADR 0003](0003-async-config-loading.md) has the CLI load the policy file and
hand the result to the process tree. It also decided what happens when the
file cannot be loaded: "malformed config degrades to the permissive policy
instead of crashing a run." The code said the same — "a broken config must
never crash the run".

The permissive policy is observe mode with nothing denied. So this:

```js
// dephawk.config.cjs
module.exports = { mode: 'enforce', default: {}, packages: {} ;
```

ran the command with no protection at all. One line on stderr said the file
had failed to load; the command ran, the report said "no monitored activity
recorded" or listed findings as things that _would_ be blocked, and the exit
code was 0. In CI, where nobody reads stderr of a green job, that is a
pipeline that believes it enforces and does not.

It was found with a file dephawk had written itself. `dephawk init --out
policy.cjs` wrote `export default { … }`, which a `.cjs` file cannot say, and
every `--config policy.cjs` run after it was unprotected.

Three more files had the same result without failing to load at all, because
`normalizePolicy` drops what it does not understand:

- `module.export = { mode: 'enforce', … }` — the module exports `{}`;
- `export const policy = { mode: 'enforce', … }` — there is no default export;
- `mode: 'enforced'` — not a mode, so the default one, observe.

## Decision

**A policy file that was named or found, and cannot be used, is an error.
Nothing is run.**

`FileConfigPolicyLoader.load()` throws `ConfigLoadError` when:

1. the import fails — the file is not there, does not parse, or throws;
2. what it exports is not an object;
3. the object has none of `mode`, `authority`, `default`, `packages`;
4. `mode` is there and is neither `'observe'` nor `'enforce'`.

`dephawk run` and `dephawk guard` print the reason, say that nothing was run,
and exit 1. It makes no difference how the file was chosen (`--config`,
`DEPHAWK_CONFIG`, or found in the working directory), and `--enforce` /
`--observe` do not stand in for it: a flag sets the mode, it is not the
policy.

Everything else `normalizePolicy` drops is still dropped. A grant that is not
understood is a grant that is not given, and that is the strict direction —
the run is refused more, not less.

`dephawk init` writes the module syntax the file will be loaded as: CommonJS
for `.cjs`, an ES module for `.mjs`, and for anything else what the nearest
`package.json` makes it (`"type": "module"`, or CommonJS).

## Consequences

- A run that used to go ahead unprotected now stops. That is the point, and
  it is also a change someone will meet as a red pipeline: the file was
  broken before, and now it says so.
- No policy file is still no policy: `dephawk run <command>` in a project
  without one observes, as before.
- `dephawk init` does not read the existing file, so `dephawk init --force
<command>` is always a way out of a file that cannot be repaired.
- `FileConfigPolicyLoader` is exported. A program that called `load()` and
  relied on getting the permissive policy back for a broken file now gets a
  rejection. Its `warn` option is kept so callers compile, and is not called.

## Considered and rejected

- **Fall back to enforce with nothing granted.** Fails closed, but the run
  that follows is not the one the file describes either: every grant in it is
  gone, the command fails in a hundred places, and the one line that explains
  why is above all of them.
- **Stop only when the file, or a flag, asked for enforce.** The file cannot
  be asked: it did not load. And an observe policy that silently is not the
  one written is still a report about a different policy.
- **Validate every key.** A misspelt `packages` or an unknown capability drops
  grants, which makes the run stricter. Refusing those too would be a schema,
  and a schema turns every new key into a breaking change for older versions
  reading newer files.

## Not covered

- `DEPHAWK_MODE` with a value that is not a mode is still ignored.
- `node --import dephawk/register` without the CLI reads no file (ADR 0003).
  A `DEPHAWK_POLICY` that does not parse is the permissive policy there: that
  JSON is written by the CLI, and a child process cannot be handed a different
  one (red-team case `child-mode-downgrade`).
