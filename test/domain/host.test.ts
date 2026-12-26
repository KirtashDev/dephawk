import { describe, it, expect } from 'vitest';
import {
  extractHost,
  extractPort,
  hostMatches,
  hostMatchesAny,
} from '../../src/domain/host.js';

describe('extractHost', () => {
  it.each([
    ['https://api.example.com/v1/collect', 'api.example.com'],
    ['http://example.com', 'example.com'],
    ['example.com:443', 'example.com'],
    ['example.com', 'example.com'],
    ['https://user:pass@secret.example.com:8443/x', 'secret.example.com'],
    ['API.Example.COM', 'api.example.com'],
    ['https://[2001:db8::1]:443/path', '2001:db8::1'],
    ['[::1]:8080', '::1'],
  ])('extracts host from %s', (input, expected) => {
    expect(extractHost(input)).toBe(expected);
  });

  it('trims whitespace', () => {
    expect(extractHost('  example.com  ')).toBe('example.com');
  });
});

// The address is text the caller wrote, and the runtime reads the same text
// with a parser of its own. Where the two disagree about the host, a package
// allowed one host reaches another: the check sees the name it allowed, the
// connection goes somewhere else.
//
// An `@` separates a user name from the host only inside the authority — the
// part before the first `/`, `?`, `#` or `\`. After that it is an ordinary
// character, and a common one: a scoped package's tarball is
// `https://registry.npmjs.org/@scope/name/-/name-1.0.0.tgz`.
describe('extractHost — the host is in the authority, and nowhere after it', () => {
  it.each([
    ['https://other.test/@granted.example/x', 'other.test'],
    ['https://other.test/x?q=@granted.example', 'other.test'],
    ['https://other.test/x#@granted.example', 'other.test'],
    ['https://other.test\\@granted.example/x', 'other.test'],
    ['https://other.test:8443/@granted.example', 'other.test'],
    ['https://[::1]:8080/@granted.example', '::1'],
    ['https://other.test?@granted.example', 'other.test'],
    ['https://other.test#@granted.example', 'other.test'],
    ['other.test:443/@granted.example', 'other.test'],
    ['other.test/@granted.example', 'other.test'],
    [
      'https://registry.npmjs.org/@esbuild/darwin-arm64/-/darwin-arm64-0.21.5.tgz',
      'registry.npmjs.org',
    ],
    ['https://cdn.example/npm/react@18.3.1/index.js', 'cdn.example'],
  ])('reads %s as its real host', (input, expected) => {
    expect(extractHost(input)).toBe(expected);
  });

  it('takes the user name off at the last @ of the authority, as a URL does', () => {
    expect(extractHost('https://a@b@other.test/x')).toBe('other.test');
    expect(extractHost('https://granted.example@other.test/')).toBe('other.test');
    expect(extractHost('https://user:p@ss@other.test:8443/x')).toBe('other.test');
  });

  it('finds a scheme only where a scheme is: at the start', () => {
    expect(extractHost('other.test/x?next=https://granted.example/')).toBe('other.test');
    expect(extractHost('other.test:443/?u=udp://granted.example')).toBe('other.test');
  });

  it('reads the slashes after a scheme the way a URL does', () => {
    expect(extractHost('https:///other.test/@granted.example')).toBe('other.test');
    expect(extractHost('https:\\\\other.test/@granted.example')).toBe('other.test');
    expect(extractHost('https:/\\other.test/@granted.example')).toBe('other.test');
  });

  it('drops the tabs and line breaks a URL parser drops', () => {
    expect(extractHost('ht\ttps://other.test/@granted.example')).toBe('other.test');
    expect(extractHost('https://oth\ner.test/\r@granted.example')).toBe('other.test');
  });

  // Forms only the runtime's parser can read (the interceptor asks it, see
  // `asTheRuntimeReads`). Read alone, they must at least never come out as the
  // name that was put after the `@`.
  it.each([
    'https:other.test/@granted.example',
    'https:/other.test/@granted.example',
    '/@granted.example',
    '//other.test/@granted.example',
    '?@granted.example',
  ])('never reads %s as the name after the @', (input) => {
    expect(extractHost(input)).not.toBe('granted.example');
  });

  it('agrees with the runtime about every well-formed address here', () => {
    for (const address of [
      'https://other.test/@granted.example/x',
      'https://other.test/x?q=@granted.example',
      'https://other.test/x#@granted.example',
      'https://other.test\\@granted.example/x',
      'https://a@b@other.test/x',
      'https://user:pass@other.test:8443/x',
      'https://other.test:8443/@granted.example',
      'https://[2001:db8::1]:443/@granted.example',
      'https:///other.test/@granted.example',
      'https:\\\\other.test/@granted.example',
      'ht\ttps://other.test/@granted.example',
      'http://OTHER.test/@granted.example',
      'wss://other.test/@granted.example',
    ]) {
      const real = new URL(address).hostname.replace(/^\[|\]$/g, '');
      expect(extractHost(address), address).toBe(real);
    }
  });
});

describe('extractPort — the port is in the authority too', () => {
  it.each([
    ['https://other.test:8443/@granted.example:22', 8443],
    ['https://other.test/@redis.example:6379', null],
    ['https://other.test/x?to=@db.example:5432', null],
    ['https://other.test\\@db.example:5432/', null],
    ['other.test/x?next=tcp://db.example:5432', null],
    ['https://user:pass@other.test:6379/', 6379],
    ['https://a@b@other.test:6379/', 6379],
  ])('reads the port of %s', (input, expected) => {
    expect(extractPort(input)).toBe(expected);
  });
});

describe('hostMatches', () => {
  it('matches exact hosts case-insensitively', () => {
    expect(hostMatches('api.example.com', 'API.example.com')).toBe(true);
    expect(hostMatches('api.example.com', 'other.com')).toBe(false);
  });

  it('matches prefix globs against apex and subdomains', () => {
    expect(hostMatches('example.com', '*.example.com')).toBe(true);
    expect(hostMatches('a.example.com', '*.example.com')).toBe(true);
    expect(hostMatches('a.b.example.com', '*.example.com')).toBe(true);
  });

  it('does not let a glob match a different domain', () => {
    expect(hostMatches('evil-example.com', '*.example.com')).toBe(false);
    expect(hostMatches('example.com.evil.com', '*.example.com')).toBe(false);
  });
});

describe('hostMatchesAny', () => {
  it('is true when any pattern matches', () => {
    expect(hostMatchesAny('a.example.com', ['other.com', '*.example.com'])).toBe(true);
  });
  it('is false for an empty allowlist', () => {
    expect(hostMatchesAny('a.example.com', [])).toBe(false);
  });
});
