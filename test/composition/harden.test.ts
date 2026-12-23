import { describe, it, expect } from 'vitest';
import {
  nodePermissionFlags,
  parseVersion,
  runtimeName,
  withDenoCeiling,
} from '../../src/composition/harden.js';
import type { ProcessCeiling } from '../../src/domain/process-ceiling.js';

const sealed = (...names: ProcessCeiling['sealed'][number][]): ProcessCeiling => ({
  sealed: names,
});
const ALL = sealed('spawn', 'native', 'inspector');

describe('nodePermissionFlags', () => {
  it('turns the model on and leaves the filesystem to dephawk', () => {
    expect(nodePermissionFlags(ALL, [24, 2])).toEqual([
      '--permission',
      '--allow-fs-read=*',
      '--allow-fs-write=*',
    ]);
  });

  it('allows back each class that is not sealed', () => {
    expect(nodePermissionFlags(sealed('native', 'inspector'), [24, 2])).toEqual([
      '--permission',
      '--allow-fs-read=*',
      '--allow-fs-write=*',
      '--allow-child-process',
      '--allow-worker',
    ]);
    expect(nodePermissionFlags(sealed('spawn', 'inspector'), [24, 2])).toContain(
      '--allow-addons',
    );
    expect(nodePermissionFlags(sealed('spawn', 'inspector'), [24, 2])).toContain(
      '--allow-wasi',
    );
  });

  it('only names flags the Node it is for accepts', () => {
    // An unknown flag in NODE_OPTIONS stops Node before it starts.
    const open = sealed();
    expect(nodePermissionFlags(open, [22, 13])).not.toContain('--allow-inspector');
    expect(nodePermissionFlags(open, [22, 13])).not.toContain('--allow-net');
    expect(nodePermissionFlags(open, [24, 0])).toContain('--allow-inspector');
    expect(nodePermissionFlags(open, [24, 0])).not.toContain('--allow-net');
    expect(nodePermissionFlags(open, [25, 0])).toContain('--allow-net');
  });

  it('keeps the network open where Node gates it: hosts are dephawk’s to decide', () => {
    expect(nodePermissionFlags(ALL, [25, 5])).toContain('--allow-net');
  });

  it('refuses a Node without a stable permission model', () => {
    expect(nodePermissionFlags(ALL, [20, 19])).toBeNull();
    expect(nodePermissionFlags(ALL, [22, 12])).toBeNull();
    expect(nodePermissionFlags(ALL, [22, 13])).not.toBeNull();
  });
});

describe('withDenoCeiling', () => {
  it('puts deny flags after the subcommand, where they beat -A', () => {
    expect(withDenoCeiling(['run', '-A', 'app.ts'], ALL)).toEqual([
      'run',
      '--deny-run',
      '--deny-ffi',
      '-A',
      'app.ts',
    ]);
  });

  it('denies only what is sealed', () => {
    expect(withDenoCeiling(['run', 'app.ts'], sealed('native'))).toEqual([
      'run',
      '--deny-ffi',
      'app.ts',
    ]);
    expect(withDenoCeiling(['run', 'app.ts'], sealed('inspector'))).toEqual([
      'run',
      'app.ts',
    ]);
  });

  it('does not repeat a flag already there, or touch a command that runs nothing', () => {
    expect(withDenoCeiling(['run', '--deny-run', 'app.ts'], sealed('spawn'))).toEqual([
      'run',
      '--deny-run',
      'app.ts',
    ]);
    expect(withDenoCeiling(['fmt'], ALL)).toEqual(['fmt']);
    expect(withDenoCeiling([], ALL)).toEqual([]);
  });
});

describe('parseVersion / runtimeName', () => {
  it('reads a runtime version', () => {
    expect(parseVersion('v22.13.1\n')).toEqual([22, 13]);
    expect(parseVersion('25.5.0')).toEqual([25, 5]);
    expect(parseVersion('not a version')).toBeNull();
  });

  it('names a runtime from a path', () => {
    expect(runtimeName('/usr/local/bin/node')).toBe('node');
    expect(runtimeName('C:\\Program Files\\nodejs\\node.exe')).toBe('node');
    expect(runtimeName('deno')).toBe('deno');
  });
});
