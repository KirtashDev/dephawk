import { describe, it, expect, beforeAll } from 'vitest';
import { execSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const registerPath = resolve('dist/register.js');

// `register.js` is what every monitored process loads first. An ES `import` of
// a built-in there makes the runtime build that module's ES facade before
// dephawk has patched anything — and from then on a dependency's
// `import { readFileSync } from 'node:fs'` is handed the original (0.6.13; and
// again, on Bun, when one `import { existsSync }` was added in 0.17).
//
// Built-ins dephawk patches are taken with `loadBuiltin` instead. The few it
// only *uses*, and never hooks, are the whole list below. Adding to it is a
// decision: it means that module's exports can never be intercepted.
const NEVER_PATCHED = ['url', 'path', 'async_hooks'];

beforeAll(() => {
  if (!existsSync(registerPath)) {
    execSync('npm run build', { stdio: 'ignore' });
  }
});

describe('the register bundle', () => {
  it('statically imports only built-ins dephawk never patches', () => {
    const source = readFileSync(registerPath, 'utf8');
    const imported = [
      ...source.matchAll(/^\s*import\s[^'"]*?from\s*['"]([^'"]+)['"]/gm),
      ...source.matchAll(/^\s*import\s*['"]([^'"]+)['"]/gm),
      ...source.matchAll(/^\s*export\s[^'"]*?from\s*['"]([^'"]+)['"]/gm),
    ].map((match) => (match[1] ?? '').replace(/^node:/, ''));

    expect(imported.length).toBeGreaterThan(0);
    expect(
      [...new Set(imported)].filter((name) => !NEVER_PATCHED.includes(name)),
    ).toEqual([]);
  });
});
