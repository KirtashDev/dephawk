import { describe, expect, it } from 'vitest';
import { namesThisHost } from '../../src/domain/host-identity.js';

const ME = { user: 'jdoe', host: 'Janes-MacBook.local' };

describe('namesThisHost — a username and a hostname inside a looked-up name', () => {
  it.each([
    // The shape bk-aem-tools and ati-scrolls-popups used (2026-12-27).
    'bkaem.jdoe.Janes-MacBook.local.shop.1798446421922.oob.example.invalid',
    'JDOE.janes-macbook.oob.example.invalid',
    'jdoe-janes-macbook.x.example.invalid',
    'janes-macbook_jdoe.x.example.invalid',
    'https://jdoe.janes-macbook.example.invalid/a',
    // The same two, hex-encoded, as one label or as two.
    `${Buffer.from('jdoe.Janes-MacBook').toString('hex')}.example.invalid`,
    `${Buffer.from('jdoe').toString('hex')}.${Buffer.from('Janes-MacBook').toString('hex')}.example.invalid`,
  ])('recognises %s', (name) => {
    expect(namesThisHost(name, ME)).toBe(true);
  });

  it.each([
    'Janes-MacBook.local', // a machine looking itself up
    'janes-macbook.corp.example.com',
    'jdoe.example.com', // a personal domain
    'registry.npmjs.org',
    'johndoes.janes-macbooks.example.com', // neither, as whole words
    'cdn.jdoe.janes-macbook', // the registered name is not payload
    'https://example.com/jdoe/janes-macbook', // a path is not a lookup
  ])('leaves %s alone', (name) => {
    expect(namesThisHost(name, ME)).toBe(false);
  });

  it('needs both, in two places: a container whose user and host are one word', () => {
    const container = { user: 'node', host: 'node' };
    expect(namesThisHost('node.example.example.com', container)).toBe(false);
    expect(namesThisHost('node.node.example.com', container)).toBe(true);
  });

  it('says nothing when the machine has no name to speak of', () => {
    expect(
      namesThisHost('root.localhost.example.com', { user: 'root', host: 'localhost' }),
    ).toBe(false);
    expect(namesThisHost('a.b.example.com', { user: 'a', host: 'b' })).toBe(false);
    expect(namesThisHost('x.y.example.com', { user: '', host: '' })).toBe(false);
  });
});
