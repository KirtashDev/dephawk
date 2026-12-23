import { afterEach, describe, expect, it } from 'vitest';
import {
  configureEgressTunnel,
  egressEndpoint,
  egressRefusal,
  goesThroughProxy,
  pointedAtProxy,
  resetEgressTunnel,
  withEgressVariables,
} from '../../../src/adapters/interceptors/egress-tunnel.js';

const URL = 'http://127.0.0.1:4000';

const started = (more: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv => ({
  DEPHAWK_EGRESS: '127.0.0.1:4000',
  DEPHAWK_EGRESS_HOSTS: 'api.example.test,*.cdn.example.test',
  HTTP_PROXY: URL,
  http_proxy: URL,
  HTTPS_PROXY: URL,
  https_proxy: URL,
  NO_PROXY: 'localhost,127.0.0.1,::1',
  ...more,
});

afterEach(() => {
  resetEgressTunnel();
  for (const name of ['HTTP_PROXY', 'http_proxy', 'HTTPS_PROXY', 'https_proxy']) {
    delete process.env[name];
  }
});

describe('configureEgressTunnel', () => {
  it('is nothing when the run has no proxy', () => {
    configureEgressTunnel({});

    expect(egressEndpoint()).toBeNull();
    expect(goesThroughProxy('example.com')).toBe(false);
    expect(egressRefusal('example.com', 443)).toBeNull();
  });

  it('reads where the proxy is, and takes its variables out of this process', () => {
    const env = started();

    configureEgressTunnel(env);

    expect(egressEndpoint()).toEqual({ host: '127.0.0.1', port: 4000 });
    expect(env['HTTPS_PROXY']).toBeUndefined();
    expect(env['http_proxy']).toBeUndefined();
    // Not a variable that points anywhere: it stays.
    expect(env['NO_PROXY']).toBe('localhost,127.0.0.1,::1');
  });

  it('leaves alone a proxy variable that is not its own', () => {
    const env = started({ HTTPS_PROXY: 'http://proxy.corp.test:3128' });

    configureEgressTunnel(env);

    expect(env['HTTPS_PROXY']).toBe('http://proxy.corp.test:3128');
    expect(env['HTTP_PROXY']).toBeUndefined();
  });

  it('will only ever send connections to this machine', () => {
    for (const elsewhere of [
      'evil.test:4000',
      '10.0.0.1:4000',
      'not a port',
      '127.0.0.1',
    ]) {
      configureEgressTunnel({ DEPHAWK_EGRESS: elsewhere });
      expect(egressEndpoint()).toBeNull();
    }
  });
});

describe('goesThroughProxy', () => {
  it('is everything that is not this machine', () => {
    configureEgressTunnel(started());

    expect(goesThroughProxy('api.example.test')).toBe(true);
    expect(goesThroughProxy('10.0.0.1')).toBe(true);
    expect(goesThroughProxy('localhost')).toBe(false);
    expect(goesThroughProxy('127.0.0.1')).toBe(false);
    expect(goesThroughProxy('::1')).toBe(false);
  });
});

describe('egressRefusal', () => {
  it('is nothing for a host the run may reach', () => {
    configureEgressTunnel(started());

    expect(egressRefusal('api.example.test', 443)).toBeNull();
    expect(egressRefusal('img.cdn.example.test', 443)).toBeNull();
  });

  it('is the error the kernel would give, with the name and the way to allow it', () => {
    configureEgressTunnel(started());

    const error = egressRefusal('evil.test', 443) as NodeJS.ErrnoException & {
      address: string;
      port: number;
    };

    expect(error.code).toBe('EPERM');
    expect(error.syscall).toBe('connect');
    expect(error.address).toBe('evil.test');
    expect(error.port).toBe(443);
    expect(error.message).toContain('connect EPERM evil.test:443');
    expect(error.message).toContain('--sandbox-connect evil.test');
  });
});

describe('what a child process is given', () => {
  it('nothing, when there is no proxy', () => {
    const env = { PATH: '/bin' };

    expect(pointedAtProxy(env)).toBe(env);
    expect(withEgressVariables(() => process.env['HTTPS_PROXY'])).toBeUndefined();
  });

  it('the proxy variables, in an environment that was written out', () => {
    configureEgressTunnel(started());
    const env = { PATH: '/bin', HTTPS_PROXY: 'http://somewhere.else.test:1' };

    const pointed = pointedAtProxy(env);

    expect(pointed).not.toBe(env);
    expect(pointed['PATH']).toBe('/bin');
    expect(pointed['HTTPS_PROXY']).toBe(URL);
    expect(pointed['http_proxy']).toBe(URL);
    expect(pointed['NO_PROXY']).toBe('localhost,127.0.0.1,::1');
    // The caller's own object is not changed.
    expect(env['HTTPS_PROXY']).toBe('http://somewhere.else.test:1');
    // …and one that already has them is passed through as it is.
    expect(pointedAtProxy(pointed)).toBe(pointed);
  });

  it('and, in the one it inherits, only for as long as the spawn takes', () => {
    configureEgressTunnel(started());

    const during = withEgressVariables(() => process.env['HTTPS_PROXY']);

    expect(during).toBe(URL);
    expect(process.env['HTTPS_PROXY']).toBeUndefined();
  });

  it('takes them back out even when the spawn throws', () => {
    configureEgressTunnel(started());

    expect(() =>
      withEgressVariables(() => {
        throw new Error('ENOENT');
      }),
    ).toThrow('ENOENT');
    expect(process.env['HTTPS_PROXY']).toBeUndefined();
  });
});
