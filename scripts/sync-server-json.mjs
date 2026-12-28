// Keeps `server.json` (the MCP Registry entry) on the version in `package.json`.
//
// The registry refuses an entry whose version is not the published package's,
// and a version once registered cannot be changed. `npm version` runs this as
// its `version` script, so a release bumps both files or neither.
import { readFileSync, writeFileSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const { version } = JSON.parse(readFileSync(new URL('package.json', root), 'utf8'));
const path = new URL('server.json', root);
const server = JSON.parse(readFileSync(path, 'utf8'));

server.version = version;
for (const entry of server.packages) entry.version = version;

writeFileSync(path, `${JSON.stringify(server, null, 2)}\n`);
