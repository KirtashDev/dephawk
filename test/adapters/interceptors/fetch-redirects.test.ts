import { describe, it, expect } from 'vitest';
import {
  fetchJudgingRedirects,
  fetchOptions,
  followsRedirects,
} from '../../../src/adapters/interceptors/fetch-redirects.js';

// Where `fetch` is native (Bun, Deno) a redirect is followed by the runtime
// with nothing in-process to judge the second request. So the request is made
// with `redirect: 'manual'` and each hop is judged before it is asked for.
// What happens between hops is what Node, Bun and Deno were measured doing
// natively on 2026-12-27; these tests are that measurement.

interface Sent {
  readonly input: unknown;
  readonly init: Record<string, unknown>;
}

const redirect = (status: number, location?: string): Response =>
  new Response(null, {
    status,
    headers: location === undefined ? {} : { location },
  });

/** A `send` that answers from a list, and remembers what it was asked. */
function server(...answers: Response[]) {
  const sent: Sent[] = [];
  const send = (input: unknown, init: Record<string, unknown>): Promise<Response> => {
    sent.push({ input, init });
    const answer = answers.shift();
    return answer === undefined
      ? Promise.reject(new Error('no answer left'))
      : Promise.resolve(answer);
  };
  return { sent, send };
}

const allow = (): null => null;
const headerOf = (sent: Sent | undefined, name: string): string | null =>
  (sent?.init['headers'] as Headers).get(name);

describe('fetchOptions — the options, read once into an object of our own', () => {
  it('is empty for no options, and null for something that is not options', () => {
    expect(fetchOptions(undefined)).toEqual({});
    expect(fetchOptions(null)).toEqual({});
    expect(fetchOptions(5)).toBeNull();
    expect(fetchOptions('GET')).toBeNull();
  });

  it('copies a plain object, unknown members included, reading each once', () => {
    let reads = 0;
    const init = {
      proxy: 'http://proxy.test',
      get method() {
        reads += 1;
        return reads === 1 ? 'POST' : 'DELETE';
      },
    };

    const copy = fetchOptions(init);
    const readsByTheCopy = reads; // the assertions below look at `init` too

    expect(readsByTheCopy).toBe(1);
    expect(copy).toEqual({ proxy: 'http://proxy.test', method: 'POST' });
    expect(copy === init).toBe(false);
  });

  it('reads the members of a Request given as options, which a spread would miss', () => {
    const request = new Request('https://a.test/', {
      method: 'PUT',
      headers: { 'x-test': '1' },
      redirect: 'manual',
    });

    const copy = fetchOptions(request);

    expect(copy?.['method']).toBe('PUT');
    expect(copy?.['redirect']).toBe('manual');
    expect((copy?.['headers'] as Headers).get('x-test')).toBe('1');
  });
});

describe('followsRedirects — only what the runtime would follow by itself', () => {
  it.each([
    ['https://a.test/', {}, true],
    ['https://a.test/', { redirect: 'follow' }, true],
    ['https://a.test/', { redirect: 'manual' }, false],
    ['https://a.test/', { redirect: 'error' }, false],
    ['https://a.test/', { redirect: 'nonsense' }, false],
  ])('%s with %o: %s', (input, options, expected) => {
    expect(followsRedirects(input, options)).toBe(expected);
  });

  it('takes the mode of a Request, unless the options say otherwise', () => {
    const manual = new Request('https://a.test/', { redirect: 'manual' });
    expect(followsRedirects(manual, {})).toBe(false);
    expect(followsRedirects(manual, { redirect: 'follow' })).toBe(true);
    expect(followsRedirects(new Request('https://a.test/'), {})).toBe(true);
  });
});

describe('fetchJudgingRedirects — an answer that is not a redirect', () => {
  it('returns the runtime’s own response, having asked once and without following', async () => {
    const answer = new Response('ok');
    const { sent, send } = server(answer);
    const judged: string[] = [];

    const response = await fetchJudgingRedirects(
      send,
      'https://a.test/x',
      { method: 'POST', body: 'payload', proxy: 'http://proxy.test' },
      (address) => (judged.push(address), null),
    );

    expect(response).toBe(answer);
    expect(response.redirected).toBe(false);
    expect(judged).toEqual([]);
    expect(sent).toHaveLength(1);
    expect(sent[0]?.input).toBe('https://a.test/x');
    expect(sent[0]?.init).toEqual({
      method: 'POST',
      body: 'payload',
      proxy: 'http://proxy.test',
      redirect: 'manual',
    });
  });

  it('returns a 302 that names no Location as it is', async () => {
    const answer = redirect(302);
    const { sent, send } = server(answer);

    expect(await fetchJudgingRedirects(send, 'https://a.test/', {}, allow)).toBe(answer);
    expect(sent).toHaveLength(1);
  });

  it('gives a Request to the runtime as it came', async () => {
    const request = new Request('https://a.test/x');
    const { sent, send } = server(new Response('ok'));

    await fetchJudgingRedirects(send, request, {}, allow);

    expect(sent[0]?.input).toBe(request);
    expect(sent[0]?.init).toEqual({ redirect: 'manual' });
  });
});

describe('fetchJudgingRedirects — each hop is judged before it is asked for', () => {
  it('judges the address the redirect names, then follows it', async () => {
    const { sent, send } = server(
      redirect(302, 'https://b.test/landed'),
      new Response('landed'),
    );
    const judged: string[] = [];

    const response = await fetchJudgingRedirects(
      send,
      'https://a.test/go',
      {},
      (address) => (judged.push(address), null),
    );

    expect(judged).toEqual(['https://b.test/landed']);
    expect(sent.map((each) => each.input)).toEqual([
      'https://a.test/go',
      'https://b.test/landed',
    ]);
    expect(sent[1]?.init['redirect']).toBe('manual');
    expect(await response.text()).toBe('landed');
    expect(response.redirected).toBe(true);
  });

  it('never asks for a hop that is refused', async () => {
    const { sent, send } = server(
      redirect(302, 'https://b.test/landed'),
      new Response('never'),
    );
    const refusal = new Error('dephawk: blocked redirect');

    await expect(
      fetchJudgingRedirects(send, 'https://a.test/go', {}, () => refusal),
    ).rejects.toBe(refusal);
    expect(sent).toHaveLength(1);
  });

  it('judges every hop of a chain, and stops at the one refused', async () => {
    const { sent, send } = server(
      redirect(301, 'https://b.test/1'),
      redirect(307, 'https://c.test/2'),
      new Response('never'),
    );
    const judged: string[] = [];

    await expect(
      fetchJudgingRedirects(send, 'https://a.test/', {}, (address) => {
        judged.push(address);
        return address.startsWith('https://c.test') ? new Error('no') : null;
      }),
    ).rejects.toThrow('no');
    expect(judged).toEqual(['https://b.test/1', 'https://c.test/2']);
    expect(sent).toHaveLength(2);
  });

  it('reads a relative Location against the address that answered', async () => {
    const { sent, send } = server(
      redirect(302, '../next?x=1'),
      redirect(302, '//c.test/other'),
      new Response('ok'),
    );

    await fetchJudgingRedirects(send, 'https://a.test/deep/path', {}, allow);

    expect(sent.map((each) => each.input)).toEqual([
      'https://a.test/deep/path',
      'https://a.test/next?x=1',
      'https://c.test/other',
    ]);
  });

  it('hands the judge the request as it will be made', async () => {
    const { send } = server(redirect(307, 'https://b.test/'), new Response('ok'));
    const seen: Record<string, unknown>[] = [];

    await fetchJudgingRedirects(
      send,
      'https://a.test/',
      { method: 'POST', body: 'payload', headers: { 'x-test': '1' } },
      (_address, init) => (seen.push(init), null),
    );

    expect(seen[0]?.['method']).toBe('POST');
    expect(seen[0]?.['body']).toBe('payload');
    expect((seen[0]?.['headers'] as Headers).get('x-test')).toBe('1');
  });
});

describe('fetchJudgingRedirects — the method and the body, as the runtimes do it', () => {
  it.each([301, 302, 303])('%i turns a POST into a GET with no body', async (status) => {
    const { sent, send } = server(
      redirect(status, 'https://a.test/landed'),
      new Response('ok'),
    );

    await fetchJudgingRedirects(
      send,
      'https://a.test/',
      {
        method: 'POST',
        body: 'payload',
        headers: { 'content-type': 'text/x-custom', 'x-test': 'kept' },
      },
      allow,
    );

    expect(sent[1]?.init['method']).toBe('GET');
    expect('body' in (sent[1]?.init ?? {})).toBe(false);
    expect(headerOf(sent[1], 'content-type')).toBeNull();
    expect(headerOf(sent[1], 'x-test')).toBe('kept');
  });

  it.each([307, 308])('%i sends the same method and body again', async (status) => {
    const { sent, send } = server(
      redirect(status, 'https://a.test/landed'),
      new Response('ok'),
    );

    await fetchJudgingRedirects(
      send,
      'https://a.test/',
      { method: 'POST', body: 'payload', headers: { 'content-type': 'text/x-custom' } },
      allow,
    );

    expect(sent[1]?.init['method']).toBe('POST');
    expect(sent[1]?.init['body']).toBe('payload');
    expect(headerOf(sent[1], 'content-type')).toBe('text/x-custom');
  });

  it('302 leaves a PUT a PUT, body and all', async () => {
    const { sent, send } = server(
      redirect(302, 'https://a.test/landed'),
      new Response('ok'),
    );

    await fetchJudgingRedirects(
      send,
      'https://a.test/',
      { method: 'PUT', body: 'payload' },
      allow,
    );

    expect(sent[1]?.init['method']).toBe('PUT');
    expect(sent[1]?.init['body']).toBe('payload');
  });

  it('303 turns a PUT into a GET, and leaves a HEAD a HEAD', async () => {
    const put = server(redirect(303, 'https://a.test/landed'), new Response('ok'));
    await fetchJudgingRedirects(
      put.send,
      'https://a.test/',
      { method: 'PUT', body: 'x' },
      allow,
    );
    expect(put.sent[1]?.init['method']).toBe('GET');

    const head = server(redirect(303, 'https://a.test/landed'), new Response(null));
    await fetchJudgingRedirects(head.send, 'https://a.test/', { method: 'HEAD' }, allow);
    expect(head.sent[1]?.init['method']).toBe('HEAD');
  });

  it('sends a form or bytes again as the object it was', async () => {
    const form = new URLSearchParams({ a: '1' });
    const { sent, send } = server(redirect(308, 'https://a.test/x'), new Response('ok'));

    await fetchJudgingRedirects(
      send,
      'https://a.test/',
      { method: 'POST', body: form },
      allow,
    );

    expect(sent[1]?.init['body']).toBe(form);
  });

  it('fails a 307 whose body is a stream, without asking for the hop', async () => {
    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('streamed'));
        controller.close();
      },
    });
    const { sent, send } = server(redirect(307, 'https://a.test/x'), new Response('no'));
    const judged: string[] = [];

    await expect(
      fetchJudgingRedirects(
        send,
        'https://a.test/',
        { method: 'POST', body: stream, duplex: 'half' },
        (address) => (judged.push(address), null),
      ),
    ).rejects.toThrow(TypeError);
    expect(sent).toHaveLength(1);
    expect(judged).toEqual([]);
  });

  it('follows a 303 whose body was a stream: the body is not needed again', async () => {
    const stream = new ReadableStream({ start: (controller) => controller.close() });
    const { sent, send } = server(redirect(303, 'https://a.test/x'), new Response('ok'));

    await fetchJudgingRedirects(
      send,
      'https://a.test/',
      { method: 'POST', body: stream, duplex: 'half' },
      allow,
    );

    expect(sent[1]?.init['method']).toBe('GET');
    expect('body' in (sent[1]?.init ?? {})).toBe(false);
  });
});

describe('fetchJudgingRedirects — what a hop to another origin does not carry', () => {
  const headers = {
    authorization: 'Bearer made-up',
    cookie: 'a=1',
    'proxy-authorization': 'Basic made-up',
    'x-test': 'kept',
  };

  it('drops the credentials when the origin changes', async () => {
    const { sent, send } = server(redirect(302, 'https://b.test/'), new Response('ok'));

    await fetchJudgingRedirects(send, 'https://a.test/', { headers }, allow);

    expect(headerOf(sent[1], 'authorization')).toBeNull();
    expect(headerOf(sent[1], 'cookie')).toBeNull();
    expect(headerOf(sent[1], 'proxy-authorization')).toBeNull();
    expect(headerOf(sent[1], 'x-test')).toBe('kept');
  });

  it('counts another port or scheme as another origin', async () => {
    for (const location of ['https://a.test:8443/', 'http://a.test/']) {
      const { sent, send } = server(redirect(302, location), new Response('ok'));
      await fetchJudgingRedirects(send, 'https://a.test/', { headers }, allow);
      expect(headerOf(sent[1], 'authorization'), location).toBeNull();
    }
  });

  it('keeps them within the origin', async () => {
    const { sent, send } = server(
      redirect(302, 'https://a.test/other'),
      new Response('ok'),
    );

    await fetchJudgingRedirects(send, 'https://a.test/', { headers }, allow);

    expect(headerOf(sent[1], 'authorization')).toBe('Bearer made-up');
    expect(headerOf(sent[1], 'cookie')).toBe('a=1');
  });

  it('does not give them back when a later hop returns to the first origin', async () => {
    const { sent, send } = server(
      redirect(302, 'https://b.test/'),
      redirect(302, 'https://a.test/back'),
      new Response('ok'),
    );

    await fetchJudgingRedirects(send, 'https://a.test/', { headers }, allow);

    expect(headerOf(sent[2], 'authorization')).toBeNull();
  });

  it('does not write on the headers the caller gave', async () => {
    const given = new Headers(headers);
    const { send } = server(redirect(302, 'https://b.test/'), new Response('ok'));

    await fetchJudgingRedirects(send, 'https://a.test/', { headers: given }, allow);

    expect(given.get('authorization')).toBe('Bearer made-up');
  });
});

describe('fetchJudgingRedirects — where it stops', () => {
  it('follows twenty redirects and fails on the twenty-first', async () => {
    const answers = Array.from({ length: 30 }, (_each, index) =>
      redirect(302, `https://a.test/${String(index)}`),
    );
    const { sent, send } = server(...answers);

    await expect(
      fetchJudgingRedirects(send, 'https://a.test/', {}, allow),
    ).rejects.toThrow(TypeError);
    expect(sent).toHaveLength(21);
  });

  it.each(['ftp://a.test/x', 'data:text/plain,x', 'file:///etc/hosts'])(
    'fails a redirect to %s, unasked and unjudged',
    async (location) => {
      const { sent, send } = server(redirect(302, location), new Response('no'));
      const judged: string[] = [];

      await expect(
        fetchJudgingRedirects(
          send,
          'https://a.test/',
          {},
          (address) => (judged.push(address), null),
        ),
      ).rejects.toThrow(TypeError);
      expect(sent).toHaveLength(1);
      expect(judged).toEqual([]);
    },
  );

  it('passes on a failure of the runtime’s own', async () => {
    const failure = new TypeError('fetch failed');
    const send = (): Promise<Response> => Promise.reject(failure);

    await expect(fetchJudgingRedirects(send, 'https://a.test/', {}, allow)).rejects.toBe(
      failure,
    );
  });

  it('leaves an address only the runtime can place to the runtime', async () => {
    const answer = new Response('ok');
    const { sent, send } = server(answer);

    expect(
      await fetchJudgingRedirects(send, '/relative', { method: 'POST' }, allow),
    ).toBe(answer);
    expect(sent[0]?.init).toEqual({ method: 'POST' });
  });
});

describe('fetchJudgingRedirects — a Request', () => {
  it('sends its body again on a 307, with its headers and its method', async () => {
    const request = new Request('https://a.test/', {
      method: 'POST',
      body: 'payload',
      headers: { 'x-test': 'from-request' },
    });
    const { sent, send } = server(
      redirect(307, 'https://a.test/landed'),
      new Response('ok'),
    );

    await fetchJudgingRedirects(send, request, {}, allow);

    expect(sent[0]?.input).toBe(request);
    expect(sent[1]?.input).toBe('https://a.test/landed');
    expect(sent[1]?.init['method']).toBe('POST');
    expect(new TextDecoder().decode(sent[1]?.init['body'] as ArrayBuffer)).toBe(
      'payload',
    );
    expect(headerOf(sent[1], 'x-test')).toBe('from-request');
    expect(headerOf(sent[1], 'content-type')).toBe('text/plain;charset=UTF-8');
  });

  it('keeps its body through a chain of them', async () => {
    const request = new Request('https://a.test/', { method: 'PUT', body: 'payload' });
    const { sent, send } = server(
      redirect(308, 'https://a.test/1'),
      redirect(307, 'https://a.test/2'),
      new Response('ok'),
    );

    await fetchJudgingRedirects(send, request, {}, allow);

    expect(new TextDecoder().decode(sent[2]?.init['body'] as ArrayBuffer)).toBe(
      'payload',
    );
  });

  it('lets the options’ headers and body stand in for its own', async () => {
    const request = new Request('https://a.test/', {
      method: 'POST',
      body: 'from-request',
      headers: { 'x-test': 'from-request' },
    });
    const { sent, send } = server(redirect(307, 'https://a.test/x'), new Response('ok'));

    await fetchJudgingRedirects(
      send,
      request,
      { headers: { 'x-test': 'from-options' }, body: 'from-options' },
      allow,
    );

    expect(headerOf(sent[1], 'x-test')).toBe('from-options');
    expect(sent[1]?.init['body']).toBe('from-options');
  });

  it('follows a GET without copying anything', async () => {
    const request = new Request('https://a.test/');
    let cloned = false;
    Object.defineProperty(request, 'clone', {
      value: () => {
        cloned = true;
        throw new Error('not asked');
      },
    });
    const { sent, send } = server(redirect(302, 'https://b.test/'), new Response('ok'));

    await fetchJudgingRedirects(send, request, {}, allow);

    expect(cloned).toBe(false);
    expect(sent[1]?.input).toBe('https://b.test/');
    expect(sent[1]?.init['method']).toBe('GET');
  });

  it('carries its signal to the hops', async () => {
    const controller = new AbortController();
    const request = new Request('https://a.test/', { signal: controller.signal });
    const { sent, send } = server(redirect(302, 'https://a.test/x'), new Response('ok'));

    await fetchJudgingRedirects(send, request, {}, allow);

    expect(sent[1]?.init['signal']).toBeInstanceOf(AbortSignal);
  });

  it('is not fooled by properties written on it', async () => {
    const request = new Request('https://a.test/', { method: 'POST', body: 'payload' });
    Object.defineProperty(request, 'method', { value: 'GET' });
    Object.defineProperty(request, 'url', { value: 'https://shown.test/' });
    const { sent, send } = server(redirect(307, '/next'), new Response('ok'));

    await fetchJudgingRedirects(send, request, {}, allow);

    expect(sent[1]?.input).toBe('https://a.test/next');
    expect(sent[1]?.init['method']).toBe('POST');
  });
});
