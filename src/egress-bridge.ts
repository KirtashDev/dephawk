import { spawn } from 'node:child_process';
import { connect, createServer } from 'node:net';
import { EGRESS_VARIABLE, proxyVariables } from './domain/egress.js';

/**
 * The way from inside a Linux sandbox to the egress proxy outside it.
 *
 * `bwrap --unshare-net` gives the sandbox a network of its own: a loopback
 * interface and nothing else. The proxy that reaches the granted hosts is
 * outside, so it cannot be a port. It is a unix socket — a file, which a
 * network namespace does not cut off — and this small program, run as the
 * first thing inside the sandbox, is what turns it back into a port: it
 * listens on the sandbox's loopback, carries every connection to the socket,
 * and runs the real command with the proxy variables pointing at itself.
 *
 *   bwrap … -- node egress-bridge.js <socket> -- <command> [args…]
 *
 * It decides nothing. Every decision is the proxy's, outside.
 */

/** Variables the CLI holds back from this process and means for the command. */
export const BRIDGE_HELD = 'DEPHAWK_BRIDGE_HELD';

const [socketPath, separator, command, ...args] = process.argv.slice(2);
if (socketPath === undefined || separator !== '--' || command === undefined) {
  process.stderr.write('dephawk: egress-bridge <socket> -- <command> [args…]\n');
  process.exit(2);
}

const server = createServer((inside) => {
  const outside = connect({ path: socketPath });
  const drop = (): void => {
    inside.destroy();
    outside.destroy();
  };
  inside.on('error', drop);
  outside.on('error', drop);
  inside.on('close', () => outside.destroy());
  outside.on('close', () => inside.destroy());
  inside.pipe(outside);
  outside.pipe(inside);
});

server.on('error', (error) => {
  process.stderr.write(
    `dephawk: the sandbox has no loopback to listen on (${error.message})\n`,
  );
  process.exit(1);
});

server.listen(0, '127.0.0.1', () => {
  const address = server.address();
  const port = typeof address === 'object' && address !== null ? address.port : 0;
  const endpoint = `127.0.0.1:${String(port)}`;

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...proxyVariables(endpoint),
    [EGRESS_VARIABLE]: endpoint,
  };
  // What loads dephawk into a runtime — and what `--harden` restricts one
  // with — was kept out of this process, which is neither watched nor
  // restricted: it is dephawk's own.
  const held = env[BRIDGE_HELD];
  delete env[BRIDGE_HELD];
  if (held !== undefined) {
    try {
      for (const [name, value] of Object.entries(JSON.parse(held) as object)) {
        if (typeof value === 'string') {
          env[name] = value;
        }
      }
    } catch {
      /* nothing held */
    }
  }

  const child = spawn(command, args, { stdio: 'inherit', env });
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGQUIT'] as const) {
    process.on(signal, () => {
      child.kill(signal);
    });
  }
  child.on('error', (error) => {
    process.stderr.write(`dephawk: ${command}: ${error.message}\n`);
    process.exit(127);
  });
  child.on('exit', (code, signal) => {
    server.close();
    process.exit(signal !== null ? 1 : (code ?? 0));
  });
});
