import { writeFileSync } from 'node:fs';
import { defineConfig } from 'tsup';

const DENO_PRELOAD_SOURCE = `'use strict';
// Loaded through NODE_OPTIONS=--require, which dephawk sets for the tree it
// watches. Node gets dephawk from --import and Bun from BUN_OPTIONS, so for
// them this file is nothing. Deno reads --require from NODE_OPTIONS and has no
// other variable that loads code, so for a deno child this is the way in.
if (typeof Deno !== 'undefined') {
  require('./register.js');
}
`;

export default defineConfig({
  entry: {
    index: 'src/index.ts',
    register: 'src/register.ts',
    cli: 'src/cli.ts',
    // Run inside a Linux sandbox, in front of the command: see the file.
    'egress-bridge': 'src/egress-bridge.ts',
  },
  format: ['esm'],
  target: 'node20',
  platform: 'node',
  dts: true,
  sourcemap: true,
  clean: true,
  splitting: false,
  shims: false,
  // dephawk ships zero runtime dependencies; nothing to externalize.
  external: [],
  // The way into a `deno` child: see DENO_PRELOAD in src/composition/runtime-env.ts.
  // Written, not compiled — it is CommonJS because `--require` is, and it must
  // stay a file Node can load on every start and find nothing in.
  onSuccess: async () => {
    writeFileSync('dist/deno-preload.cjs', DENO_PRELOAD_SOURCE);
  },
});
