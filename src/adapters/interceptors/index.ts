import type {
  CapabilityInterceptor,
  Decision,
  Disposable,
  InterceptedCall,
  SurfaceState,
} from '../../application/ports.js';
import { surfacesOf, withOwner } from './support.js';
import { FsInterceptor } from './fs.interceptor.js';
import { NetInterceptor } from './net.interceptor.js';
import { SocketInterceptor } from './socket.interceptor.js';
import { DnsInterceptor } from './dns.interceptor.js';
import { ChildProcessInterceptor } from './child-process.interceptor.js';
import { WorkerInterceptor } from './worker.interceptor.js';
import { NativeAddonInterceptor } from './native.interceptor.js';
import { BindingInterceptor } from './binding.interceptor.js';
import { VmInterceptor } from './vm.interceptor.js';
import { WasmInterceptor } from './wasm.interceptor.js';
import { InspectorInterceptor } from './inspector.interceptor.js';
import { SqliteInterceptor } from './sqlite.interceptor.js';
import { ProcessMemoryInterceptor } from './process-memory.interceptor.js';
import { ModuleLoaderInterceptor } from './module-loader.interceptor.js';
import { ListenInterceptor } from './listen.interceptor.js';
import { EnvInterceptor } from './env.interceptor.js';
import { OsInterceptor } from './os.interceptor.js';
import { SchedulerInterceptor } from './scheduler.interceptor.js';
import { BunInterceptor } from './bun.interceptor.js';
import { EgressInterceptor } from './egress.interceptor.js';
import { RuntimeControlInterceptor } from './runtime-control.interceptor.js';
import type { FsInterceptorOptions } from './fs.interceptor.js';
import type { ChildProcessInterceptorOptions } from './child-process.interceptor.js';
import type { WorkerInterceptorOptions } from './worker.interceptor.js';

export type { FsInterceptorOptions } from './fs.interceptor.js';
export type { ChildProcessInterceptorOptions } from './child-process.interceptor.js';
export type { WorkerInterceptorOptions } from './worker.interceptor.js';
export {
  captureMonitoringEnv,
  restoreMonitoring,
  restoreWorkerOptions,
} from './monitored-env.js';
export type {
  MonitoringEnv,
  RestoredEnv,
  RestoredWorkerOptions,
} from './monitored-env.js';

/** Everything {@link createInterceptors} can be told. */
export interface InterceptorOptions
  extends
    FsInterceptorOptions,
    ChildProcessInterceptorOptions,
    WorkerInterceptorOptions {}

export { FsInterceptor } from './fs.interceptor.js';
export { NetInterceptor } from './net.interceptor.js';
export { SocketInterceptor } from './socket.interceptor.js';
export { DnsInterceptor } from './dns.interceptor.js';
export { ChildProcessInterceptor } from './child-process.interceptor.js';
export { WorkerInterceptor } from './worker.interceptor.js';
export { NativeAddonInterceptor } from './native.interceptor.js';
export { BindingInterceptor } from './binding.interceptor.js';
export { VmInterceptor } from './vm.interceptor.js';
export { WasmInterceptor } from './wasm.interceptor.js';
export { InspectorInterceptor } from './inspector.interceptor.js';
export { SqliteInterceptor } from './sqlite.interceptor.js';
export { ProcessMemoryInterceptor } from './process-memory.interceptor.js';
export { ModuleLoaderInterceptor } from './module-loader.interceptor.js';
export { ListenInterceptor } from './listen.interceptor.js';
export { EnvInterceptor } from './env.interceptor.js';
export { OsInterceptor } from './os.interceptor.js';
export { SchedulerInterceptor } from './scheduler.interceptor.js';
export { BunInterceptor } from './bun.interceptor.js';
export { EgressInterceptor } from './egress.interceptor.js';
export { RuntimeControlInterceptor } from './runtime-control.interceptor.js';

/**
 * The default interceptor set, in install order. Adding a capability means
 * adding one class here — the Monitor and the rest of the core never change
 * (open for extension, closed for modification).
 *
 * The scheduler interceptor comes first and records no capability of its own:
 * it keeps attribution alive across async boundaries so the others can name a
 * culprit for deferred calls.
 */
export function createInterceptors(
  options: InterceptorOptions = {},
): CapabilityInterceptor[] {
  return withSurfaces([
    new SchedulerInterceptor(),
    new FsInterceptor(options),
    new NetInterceptor(),
    new SocketInterceptor(),
    new DnsInterceptor(),
    // Before the env interceptor: it seeds itself from the real environment.
    new EgressInterceptor(),
    new ListenInterceptor(),
    new ChildProcessInterceptor(options),
    new WorkerInterceptor(options),
    // Bun's native API goes around every Node built-in; a no-op on Node. Before
    // the env interceptor, like the child-process one: its install-time
    // snapshot of the environment must not be read through the env proxy.
    new BunInterceptor(options),
    // The process acting on itself: `execve`, signals, V8 flags, WASI, FFI.
    // Also before the env interceptor, for the same reason.
    new RuntimeControlInterceptor(options),
    new NativeAddonInterceptor(),
    new BindingInterceptor(),
    new SqliteInterceptor(),
    new ProcessMemoryInterceptor(),
    new ModuleLoaderInterceptor(),
    new VmInterceptor(),
    new WasmInterceptor(),
    new InspectorInterceptor(),
    new EnvInterceptor(),
    new OsInterceptor(),
  ]);
}

/**
 * Give every interceptor a `surfaces()` report without any of them having to
 * write one.
 *
 * Almost every hook goes through `patchMethod`, which records what it replaced
 * under whichever interceptor is installing at that moment. Wrapping `install`
 * is what names that moment. An interceptor that already implements `surfaces`
 * (because it hooks something `patchMethod` does not see — a proxy, a guarded
 * accessor) keeps its own and has the recorded ones added to it.
 */
function withSurfaces(
  interceptors: readonly CapabilityInterceptor[],
): CapabilityInterceptor[] {
  return interceptors.map((interceptor) => ({
    name: interceptor.name,
    install: (record: (call: InterceptedCall) => Decision): Disposable =>
      withOwner(interceptor.name, () => interceptor.install(record)),
    surfaces: (): readonly SurfaceState[] => [
      ...(interceptor.surfaces?.() ?? []),
      ...surfacesOf(interceptor.name),
    ],
  }));
}
