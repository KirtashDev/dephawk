import { describe, it, expect } from 'vitest';
import {
  envSecretTokens,
  extractSecretTokens,
  looksRandom,
  stripKnownPrefix,
} from '../../src/domain/secret-token.js';

// Every credential below is fabricated.
describe('extractSecretTokens', () => {
  it('takes the token out of an .npmrc and leaves the registry URL', () => {
    const npmrc = [
      'registry=https://registry.npmjs.org/',
      '//registry.npmjs.org/:_authToken=npm_Zk2mXv9Lp4Rt8Wn3Bc6Yd1Hs5Jf0GaQ7xT',
      'always-auth=true',
    ].join('\n');

    const tokens = extractSecretTokens(npmrc);

    expect(tokens).toEqual(['Zk2mXv9Lp4Rt8Wn3Bc6Yd1Hs5Jf0GaQ7xT']);
  });

  it('finds nothing in a file with nothing machine-generated in it', () => {
    const env = [
      'NODE_ENV=production',
      'LOG_LEVEL=debug',
      'PUBLIC_URL=https://www.example.com/application/dashboard',
      'FEATURE_FLAGS=newCheckoutFlow,darkModeToggle',
    ].join('\n');

    expect(extractSecretTokens(env)).toEqual([]);
  });

  it('takes the secrets out of a .env and leaves the settings', () => {
    const env = [
      'NODE_ENV=production',
      'STRIPE_SECRET_KEY=sk-live-4eC39HqLyjWDarjtT1zdp7dcX8nQ2mVb',
      'SESSION_SECRET=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    ].join('\n');

    expect(extractSecretTokens(env)).toEqual([
      '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
      '4eC39HqLyjWDarjtT1zdp7dcX8nQ2mVb',
    ]);
  });

  it('keeps only the signature of a JWT', () => {
    const jwt =
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.Sfl4KxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';

    expect(extractSecretTokens(`token: ${jwt}`)).toEqual([
      'Sfl4KxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
    ]);
  });

  it('skips the lines every private key of a type shares', () => {
    const body = [
      'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn',
      'NhAAAAAwEAAQAAAYEAq7Zk2mXv9Lp4Rt8Wn3Bc6Yd1Hs5Jf0GaM4tTn8VwQ2xKc6Pz0Rj5',
      'Ls9Hd3Gb7Yf1q7Zk2mXv9Lp4Rt8Wn3Bc6Yd1Hs5Jf0GaM4tTn8VwQ2xKc6Pz0Rj5Ls9Hd',
      'x1Kc6Pz0Rj5Ls9Hd3Gb7Yf1q7Zk2mXv9Lp4Rt8Wn3Bc6Yd1Hs5Jf0GaM4tTn8VwQ2xKc6',
      'Pz0Rj5Ls9Hd3Gb7Yf1q7Zk2mXv9Lp4Rt8Wn3Bc6Yd1Hs5Jf0GaM4tTn8VwQ2xKc6Pz0Rj',
      'd3Gb7Yf1q7Zk2mXv9Lp4Rt8Wn3Bc6Yd1Hs5Jf0GaM4tTn8VwQ2xKc6Pz0Rj5Ls9Hd3Gb7',
    ];
    const pem = [
      '-----BEGIN OPENSSH PRIVATE KEY-----',
      ...body,
      '-----END OPENSSH PRIVATE KEY-----',
    ].join('\n');

    const tokens = extractSecretTokens(pem);

    expect(tokens).toHaveLength(4);
    expect(tokens).not.toContain(body[0]);
    expect(tokens).not.toContain(body[1]);
    expect(tokens).toContain(body[5]);
  });

  it('does not take file paths for secrets', () => {
    const config =
      'cafile=/Users/alice/Library/Application/Certificates/corporate-root.pem';

    expect(extractSecretTokens(config)).toEqual([]);
  });

  it('caps how many tokens one file contributes', () => {
    const lines: string[] = [];
    for (let i = 0; i < 200; i++) {
      lines.push(`k${i}=${(i + 10).toString(36)}Zk2mXv9Lp4Rt8Wn3Bc6Yd1Hs5Jf0Ga${i}`);
    }

    expect(extractSecretTokens(lines.join('\n')).length).toBeLessThanOrEqual(64);
  });
});

describe('envSecretTokens', () => {
  it('takes a token whole, minus the prefix its kind announces', () => {
    expect(envSecretTokens('ghp_Zk2mXv9Lp4Rt8Wn3Bc6Yd1Hs5Jf0GaQ7xT9')).toEqual([
      'Zk2mXv9Lp4Rt8Wn3Bc6Yd1Hs5Jf0GaQ7xT9',
    ]);
  });

  it('takes only the password out of a connection string', () => {
    const tokens = envSecretTokens(
      'postgres://app:s3cr3t-Pa55word-here@db.internal:5432/main',
    );

    expect(tokens).toEqual(['s3cr3t-Pa55word-here']);
  });

  it('registers a percent-encoded password in both spellings', () => {
    const tokens = envSecretTokens('mysql://root:p%40ss%2Fw0rd-and-more@127.0.0.1/app');

    expect(tokens).toContain('p%40ss%2Fw0rd-and-more');
    expect(tokens).toContain('p@ss/w0rd-and-more');
  });

  it('takes a long, varied value even when it does not look generated', () => {
    expect(envSecretTokens('correct-horse-battery-staple')).toEqual([
      'correct-horse-battery-staple',
    ]);
  });

  it('ignores values too short or too plain to recognise without false alarms', () => {
    expect(envSecretTokens('hunter2')).toEqual([]);
    expect(envSecretTokens('aaaaaaaaaaaaaaaaaaaa')).toEqual([]);
    expect(envSecretTokens('true')).toEqual([]);
    expect(envSecretTokens('a value with spaces in it')).toEqual([]);
  });
});

describe('looksRandom / stripKnownPrefix', () => {
  it.each([
    ['Zk2mXv9Lp4Rt8Wn3Bc6Yd1Hs5Jf0Ga', true],
    ['9f86d081884c7d659a2feaa0c55ad015', true],
    ['aws_secret_access_key', false],
    ['sslCertificateAuthority', false],
    ['00000000000000000000000000000000', false],
    ['short1A', false],
  ])('%s → %s', (token, expected) => {
    expect(looksRandom(token)).toBe(expected);
  });

  it.each([
    ['ghp_abc', 'abc'],
    ['github_pat_abc', 'abc'],
    ['npm_abc', 'abc'],
    ['sk-ant-abc', 'abc'],
    ['AKIAabc', 'abc'],
    ['plain', 'plain'],
  ])('%s → %s', (token, expected) => {
    expect(stripKnownPrefix(token)).toBe(expected);
  });
});
