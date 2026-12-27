import { describe, it, expect } from 'vitest';
import {
  isInsideDirectory,
  isInstallersOwnCode,
  packageNameOf,
} from '../../src/composition/examine-package.js';
import type { DhEvent } from '../../src/domain/event.js';

describe('packageNameOf — bare name from an install spec', () => {
  it.each([
    ['lodash', 'lodash'],
    ['lodash@4.17.21', 'lodash'],
    ['lodash@latest', 'lodash'],
    ['@scope/pkg', '@scope/pkg'],
    ['@scope/pkg@1.2.3', '@scope/pkg'],
    ['@scope/pkg@next', '@scope/pkg'],
  ])('%s → %s', (spec, expected) => {
    expect(packageNameOf(spec)).toBe(expected);
  });
});

describe('examinePackage — sandbox filter prefix boundaries', () => {
  // The third site with the CVE-2026-58043 shape. Here the failure mode is the
  // mirror image of over-granting: a filter that swallowed a sibling directory
  // would silently *drop* real findings from the audit.
  it('drops only what is genuinely inside the throwaway sandbox', () => {
    expect(isInsideDirectory('/tmp/dephawk-x-ab12', '/tmp/dephawk-x-ab12')).toBe(true);
    expect(
      isInsideDirectory('/tmp/dephawk-x-ab12', '/tmp/dephawk-x-ab12/node_modules/p'),
    ).toBe(true);
  });

  it('keeps a name-prefix sibling, which is a real finding', () => {
    expect(
      isInsideDirectory('/tmp/dephawk-x-ab12', '/tmp/dephawk-x-ab12-evil/loot'),
    ).toBe(false);
    expect(isInsideDirectory('/tmp/dephawk-x-ab12', '/tmp/dephawk-x-ab120/loot')).toBe(
      false,
    );
  });
});

describe('isInstallersOwnCode — what npm did, by where npm lives', () => {
  const roots = ['/usr/local/lib/node_modules/npm'];
  const event = (stack: string[], extra: Partial<DhEvent> = {}): DhEvent => ({
    capability: 'code.eval',
    package: 'undici',
    origin: 'dependency',
    detail: 'WebAssembly.compile',
    stack,
    sensitive: true,
    allowed: true,
    blocked: false,
    timestamp: 0,
    ...extra,
  });
  const npmFrame =
    'at lazyllhttp (/usr/local/lib/node_modules/npm/node_modules/undici/lib/dispatcher/client-h1.js:60:5)';

  // npm 11 ships undici; installing a package with no dependencies reported it.
  it('is true when every frame is npm’s own code or the runtime’s', () => {
    expect(
      isInstallersOwnCode(event([npmFrame, 'at node:internal/main:1:1']), roots),
    ).toBe(true);
  });

  it('is false with one frame from the package being examined', () => {
    expect(
      isInstallersOwnCode(
        event([npmFrame, 'at run (/tmp/dephawk-x-abc/node_modules/evil/install.js:3:1)']),
        roots,
      ),
    ).toBe(false);
  });

  // The same name, brought by the package itself: not in npm's directory.
  it('is false for a library of the same name in the sandbox', () => {
    expect(
      isInstallersOwnCode(
        event([
          'at f (/tmp/dephawk-x-abc/node_modules/undici/lib/dispatcher/client-h1.js:60:5)',
        ]),
        roots,
      ),
    ).toBe(false);
  });

  it('is false for a call that was blocked, whoever made it', () => {
    expect(isInstallersOwnCode(event([npmFrame], { blocked: true }), roots)).toBe(false);
  });

  it('is false when where npm lives is not known', () => {
    expect(isInstallersOwnCode(event([npmFrame]), [])).toBe(false);
  });
});
