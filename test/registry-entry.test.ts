import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

const root = fileURLToPath(new URL('../', import.meta.url));
const read = (name: string): string => readFileSync(`${root}${name}`, 'utf8');

interface RegistryEntry {
  name: string;
  description: string;
  version: string;
  packages: {
    registryType: string;
    identifier: string;
    version: string;
    transport: { type: string };
    packageArguments: { type: string; value: string }[];
  }[];
}

interface Manifest {
  name: string;
  version: string;
  mcpName: string;
  scripts: { version: string };
}

const entry = JSON.parse(read('server.json')) as RegistryEntry;
const manifest = JSON.parse(read('package.json')) as Manifest;

// The MCP Registry checks each of these when an entry is published, and a
// version once registered cannot be changed: a mismatch found there is a
// release spent. See CONTRIBUTING.md, on releasing.
describe('the MCP Registry entry (server.json)', () => {
  it('carries the name the published package claims', () => {
    expect(entry.name).toBe(manifest.mcpName);
    expect(entry.name).toBe('io.github.KirtashDev/dephawk');
  });

  it('names the npm package, at the version in package.json', () => {
    expect(entry.packages).toHaveLength(1);
    const [pkg] = entry.packages;
    expect(pkg?.registryType).toBe('npm');
    expect(pkg?.identifier).toBe(manifest.name);
    expect(pkg?.version).toBe(manifest.version);
    expect(entry.version).toBe(manifest.version);
  });

  it('starts the server the way the README does: `dephawk mcp` over stdio', () => {
    const [pkg] = entry.packages;
    expect(pkg?.transport).toEqual({ type: 'stdio' });
    expect(pkg?.packageArguments).toEqual([{ type: 'positional', value: 'mcp' }]);
    expect(read('README.md')).toContain('npx -y dephawk mcp');
  });

  it('keeps the description within the registry’s 100 characters', () => {
    expect(entry.description.length).toBeLessThanOrEqual(100);
  });

  it('is rewritten by `npm version`, and is already what that would write', () => {
    expect(manifest.scripts.version).toContain('scripts/sync-server-json.mjs');
    const before = read('server.json');
    execFileSync(process.execPath, [`${root}scripts/sync-server-json.mjs`]);
    expect(read('server.json')).toBe(before);
  });
});
