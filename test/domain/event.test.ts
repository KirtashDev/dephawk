import { describe, it, expect } from 'vitest';
import { createEvent } from '../../src/domain/event.js';

const base = {
  capability: 'fs.read' as const,
  package: 'left-pad' as string | null,
  origin: 'dependency' as const,
  detail: '/home/alice/.ssh/id_rsa',
  stack: ['at left-pad'],
  sensitive: true,
  allowed: false,
  blocked: false,
  timestamp: 42,
};

describe('createEvent', () => {
  it('produces a frozen event', () => {
    const event = createEvent(base);
    expect(Object.isFrozen(event)).toBe(true);
    expect(Object.isFrozen(event.stack)).toBe(true);
  });

  it('copies the stack so later mutation of the input does not leak in', () => {
    const stack = ['a'];
    const event = createEvent({ ...base, stack });
    stack.push('b');
    expect(event.stack).toEqual(['a']);
  });

  it('omits reason when not provided', () => {
    const event = createEvent(base);
    expect('reason' in event).toBe(false);
  });

  it('includes reason when provided', () => {
    const event = createEvent({ ...base, reason: 'blocked' });
    expect(event.reason).toBe('blocked');
  });

  it('treats an explicit undefined reason as absent', () => {
    const event = createEvent({ ...base, reason: undefined });
    expect('reason' in event).toBe(false);
  });
});

describe('createEvent — control characters are stripped', () => {
  it('replaces ESC and newline in detail and reason with spaces', () => {
    const event = createEvent({
      ...base,
      capability: 'process.spawn',
      detail: 'echo x\x1b[31mRED\nSPOOFED default:',
      reason: 'blocked\x1b[2K line',
    });
    expect(event.detail).toBe('echo x [31mRED SPOOFED default:');
    expect(event.reason).toBe('blocked [2K line');
  });
});

describe('createEvent — repeated details', () => {
  it('redacts a secret every time, however often the detail repeats', () => {
    const detail =
      'curl -H "Authorization: Bearer abcdefghijklmnop1234" https://x.example';
    for (let i = 0; i < 5; i++) {
      const event = createEvent({ ...base, capability: 'process.spawn', detail });
      expect(event.detail).not.toContain('abcdefghijklmnop1234');
      expect(event.detail).toContain('Bearer ***');
    }
  });

  it('returns a clean detail unchanged on the first and on later calls', () => {
    const detail = '/home/alice/project/README.md';
    expect(createEvent({ ...base, detail }).detail).toBe(detail);
    expect(createEvent({ ...base, detail }).detail).toBe(detail);
  });

  it('still strips control characters from a detail seen before', () => {
    const clean = '/tmp/a';
    createEvent({ ...base, detail: clean });
    expect(createEvent({ ...base, detail: '/tmp/a\u001b[2K' }).detail).toBe('/tmp/a [2K');
  });

  it('stays correct past the size of its memory', () => {
    for (let i = 0; i < 1200; i++) {
      expect(createEvent({ ...base, detail: `/tmp/file-${i}` }).detail).toBe(
        `/tmp/file-${i}`,
      );
    }
    const secret = createEvent({ ...base, detail: 'NPM_TOKEN=abcdef0123456789' });
    expect(secret.detail).toBe('NPM_TOKEN=***');
  });
});

describe('createEvent — initiator', () => {
  const base = {
    capability: 'fs.read' as const,
    package: null,
    origin: 'unknown' as const,
    detail: '/x',
    stack: [],
    sensitive: false,
    allowed: false,
    blocked: false,
    timestamp: 1,
  };

  it('is kept when given', () => {
    expect(createEvent({ ...base, initiator: 'quiet-loader' }).initiator).toBe(
      'quiet-loader',
    );
  });

  it('is absent, not undefined, when there is none', () => {
    expect('initiator' in createEvent(base)).toBe(false);
    expect('initiator' in createEvent({ ...base, initiator: undefined })).toBe(false);
  });
});
