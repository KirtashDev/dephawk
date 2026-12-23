import { describe, it, expect } from 'vitest';
import {
  destinationMatchesAny,
  dnsDestination,
  envSource,
  fileSource,
  formatFlow,
  isLocalDestination,
  parseFlow,
  parseSource,
  sourceMatches,
} from '../../src/domain/flow.js';
import { createEvent } from '../../src/domain/event.js';

describe('flow details', () => {
  it('round-trips a source and a destination', () => {
    const detail = formatFlow(envSource('NPM_TOKEN'), 'registry.npmjs.org:443');

    expect(detail).toBe('env:NPM_TOKEN → registry.npmjs.org:443');
    expect(parseFlow(detail)).toEqual({
      source: 'env:NPM_TOKEN',
      destination: 'registry.npmjs.org:443',
    });
  });

  it('is not parsed out of something that is not a flow', () => {
    expect(parseFlow('registry.npmjs.org:443')).toBeNull();
    expect(parseFlow(' → nowhere')).toBeNull();
    expect(parseFlow('env:X → ')).toBeNull();
  });

  it('survives the cleaning every event detail goes through', () => {
    const detail = formatFlow(
      fileSource('/home/ci/.npmrc'),
      dnsDestination('a.b.example'),
    );

    const event = createEvent({
      capability: 'data.egress',
      package: 'leaky',
      origin: 'dependency',
      detail,
      stack: [],
      sensitive: true,
      allowed: false,
      blocked: false,
      timestamp: 0,
    });

    expect(event.detail).toBe(detail);
    expect(parseFlow(event.detail)?.destination).toBe('dns://a.b.example');
  });

  it('names sources by kind', () => {
    expect(parseSource('env:NPM_TOKEN')).toEqual({ kind: 'env', name: 'NPM_TOKEN' });
    expect(parseSource('file:/home/ci/.npmrc')).toEqual({
      kind: 'file',
      name: '/home/ci/.npmrc',
    });
    expect(parseSource('NPM_TOKEN')).toBeNull();
  });

  it('knows which destinations are local', () => {
    expect(isLocalDestination('stdout')).toBe(true);
    expect(isLocalDestination('stderr')).toBe(true);
    expect(isLocalDestination('pipe')).toBe(true);
    expect(isLocalDestination('stdout.example.com:443')).toBe(false);
  });
});

describe('sourceMatches', () => {
  it.each([
    ['env:NPM_TOKEN', 'env:NPM_TOKEN', true],
    ['env:NPM_TOKEN', 'env:GH_TOKEN', false],
    ['env:NPM_TOKEN', 'env:*', true],
    ['env:NPM_TOKEN', 'file:*', false],
    ['env:NPM_TOKEN', '*', true],
    ['file:/home/ci/.aws/credentials', 'file:/home/ci/.aws', true],
    ['file:/home/ci/.aws/credentials', 'file:/home/ci/.aws/*', true],
    ['file:/home/ci/.npmrc', 'file:/home/ci/.aws/*', false],
    ['file:/home/ci/.npmrc', 'env:*', false],
    // An env name is exact: a prefix is not a pattern.
    ['env:NPM_TOKEN_EXTRA', 'env:NPM_TOKEN', false],
  ])('%s against %s → %s', (source, pattern, expected) => {
    expect(sourceMatches(source, pattern)).toBe(expected);
  });
});

describe('destinationMatchesAny', () => {
  it('matches a network destination by host pattern, port and scheme aside', () => {
    expect(destinationMatchesAny('registry.npmjs.org:443', ['registry.npmjs.org'])).toBe(
      true,
    );
    expect(destinationMatchesAny('a.npmjs.org:443', ['*.npmjs.org'])).toBe(true);
    expect(destinationMatchesAny('dns://x.evil.example', ['*.evil.example'])).toBe(true);
    expect(destinationMatchesAny('evil.example:443', ['registry.npmjs.org'])).toBe(false);
  });

  it('matches a local destination only by its own name', () => {
    expect(destinationMatchesAny('stdout', ['stdout'])).toBe(true);
    expect(destinationMatchesAny('stdout', ['stderr', 'registry.npmjs.org'])).toBe(false);
    // …and a host that happens to be called `stdout` is not the local stream.
    expect(destinationMatchesAny('stdout:80', ['stdout'])).toBe(false);
  });

  it('matches nothing against an empty list', () => {
    expect(destinationMatchesAny('registry.npmjs.org:443', [])).toBe(false);
    expect(destinationMatchesAny('stdout', [])).toBe(false);
  });
});
