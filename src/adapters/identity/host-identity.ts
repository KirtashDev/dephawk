import type { HostIdentity } from '../../domain/host-identity.js';
import { loadBuiltin } from '../interceptors/support.js';

/**
 * This machine's user name and hostname, or null when either cannot be had: a
 * container running under a uid with no passwd entry makes `userInfo` throw.
 *
 * Read once, while the monitor is being built — before the `os` interceptor is
 * in, so it is not reported as somebody's reconnaissance.
 */
export function readHostIdentity(): HostIdentity | null {
  try {
    const { hostname, userInfo } = loadBuiltin('node:os') as {
      hostname: () => string;
      userInfo: () => { username: string };
    };
    return { user: userInfo().username, host: hostname() };
  } catch {
    return null;
  }
}
