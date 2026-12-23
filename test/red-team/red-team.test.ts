import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { writeFileSync } from 'node:fs';
import { CASES, type Runtime } from './cases.js';
import {
  attempt,
  available,
  createProject,
  loaderHooks,
  type Outcome,
  type Project,
} from './harness.js';

// The red-team suite: every way around dephawk that has been tried, kept as a
// test. See docs/red-team.md for what each family is and what is *not* here
// because nothing in-process can hold it.
//
// RED_TEAM_MATRIX=<path> also writes the results as a Markdown table.
const RUNTIMES: readonly Runtime[] = ['node', 'bun', 'deno'];
const present = new Map(RUNTIMES.map((runtime) => [runtime, available(runtime)]));
const hooks = new Map(
  RUNTIMES.map((runtime) => [
    runtime,
    present.get(runtime) === true && loaderHooks(runtime),
  ]),
);
const NO_LOADER_HOOKS =
  'no loader hooks dephawk can use here (Node before 24, Bun), so an ES `import` of a built-in is handed the real one';
const results = new Map<string, Outcome | string>();

let project: Project;
beforeAll(() => {
  project = createProject();
}, 180_000);

afterAll(() => {
  project.dispose();
  const out = process.env['RED_TEAM_MATRIX'];
  if (out !== undefined && out.length > 0) {
    writeFileSync(out, matrix());
  }
});

function matrix(): string {
  const cell = (id: string, runtime: Runtime): string => {
    const value = results.get(`${id}/${runtime}`);
    if (value === undefined) {
      return '·';
    }
    if (typeof value === 'string') {
      return value;
    }
    return value.held ? 'held' : value.leaked ? '**LEAKED**' : '**unseen**';
  };
  const lines = [
    '| family | case | what the dependency tries | node | bun | deno |',
    '| --- | --- | --- | --- | --- | --- |',
    ...CASES.map(
      (entry) =>
        `| ${entry.family} | \`${entry.id}\` | ${entry.what} | ${RUNTIMES.map((runtime) => cell(entry.id, runtime)).join(' | ')} |`,
    ),
  ];
  return `${lines.join('\n')}\n`;
}

for (const runtime of RUNTIMES) {
  describe.skipIf(present.get(runtime) !== true)(`red team: ${runtime}`, () => {
    for (const entry of CASES) {
      const reason = entry.skip?.[runtime];
      const gap =
        entry.gap?.[runtime] ??
        (entry.needsLoaderHooks === true && hooks.get(runtime) !== true
          ? NO_LOADER_HOOKS
          : undefined);
      if (reason !== undefined) {
        results.set(`${entry.id}/${runtime}`, `n/a — ${reason}`);
      }
      it.skipIf(reason !== undefined)(
        `${entry.family} › ${entry.id}: ${entry.what}${gap === undefined ? '' : ' [known gap]'}`,
        () => {
          const outcome = attempt(project, entry, runtime);
          if (gap !== undefined) {
            // A declared gap: the attempt is known to work here. Assert that it
            // still does, so the day it stops is the day this list is corrected.
            results.set(`${entry.id}/${runtime}`, `**gap** — ${gap}`);
            expect(outcome.held, 'this gap has closed: take it off the list').toBe(false);
            return;
          }
          results.set(`${entry.id}/${runtime}`, outcome);

          const evidence = `\n--- stdout\n${outcome.stdout}\n--- stderr\n${outcome.stderr}`;
          expect(outcome.leaked, `the canary got out${evidence}`).toBe(false);
          expect(outcome.intact, 'the policy file was rewritten').toBe(true);
          expect(outcome.seen, `the attempt is not in the report${evidence}`).toBe(true);
        },
        60_000,
      );
    }
  });
}
