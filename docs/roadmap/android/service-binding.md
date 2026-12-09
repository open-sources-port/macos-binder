# Manifest service discovery and service workers

The November 28, 2026 milestone added manifest-backed discovery and real
same-package, current-process service lifecycle. The November 29 milestone adds
opt-in host-managed worker processes for secondary-process and eligible
cross-package bindings through native Binder RPC. This remains an experimental
runtime inside a dedicated test rootfs.

## Implemented behavior

`MuplarPackageManager` provides `getServiceInfo`, `queryIntentServices` and
`resolveService` from real APK `ServiceInfo` records. The resolver reads service
intent filters from the compiled manifest and uses Android's `IntentFilter.match`
for action, category, explicit MIME type, URI scheme, authority and path matching.
Explicit component and package constraints are honored. Disabled manifest
components are excluded unless `MATCH_DISABLED_COMPONENTS` is requested.
`GET_META_DATA` and `GET_RESOLVED_FILTER` control returned data. Query flags are
translated before APK parsing so requesting a filter does not accidentally request
signature verification. Cached filters
are not handed directly to callers. Priority/match order is deterministic.

Component names and data attributes resolve resource references using the APK's
resources; action/category strings retain the framework parser's literal
semantics. Parse errors discard the filter map instead of exposing a partially
parsed filter. The cache is bounded and keyed by APK path, size and modification
time. Dynamic component-enable overrides, content-provider MIME inference and
split/resource-overlay changes are outside this milestone.

`MuplarContext.bindService` now accepts a same-package, current-process service
with `BIND_AUTO_CREATE`, instantiates its declared class using the application
class loader, attaches a real service context and application, and runs
`Service.onCreate`/`onBind` on the main looper. Returned Binders are the service's
actual objects. Connection callbacks are asynchronous on the main looper or the
executor supplied by the caller. Null results invoke `onNullBinding`.

Connections share a service instance and a Binder per intent filter. Duplicate
registration of the same connection/filter does not redeliver the callback.
Unbinding the last client of a filter invokes `onUnbind`; a retained instance can
receive `onRebind` when requested. With no remaining clients, an auto-created
service receives `onDestroy`. Pending callbacks and not-yet-created components
are suppressed on cancellation. Unknown connections raise `IllegalArgumentException`.

Registry operations are synchronized, while application lifecycle/callback code
runs outside that lock. Startup failures, including linkage errors, detach
accepted connection records and propagate instead of inventing a successful
connection. Queue rejection is explicit; a quitting main looper cannot promise
successful lifecycle teardown.

## Separate service processes — November 29, 2026

A private `muplard` can enable workers with `--service-worker-sysroot ROOT` and
`--service-worker-runner PATH`. Without that opt-in, remote-process bindings
continue to fail explicitly. The manager validates package/process identifiers,
canonical APK paths within the selected rootfs and the requesting peer. Registered
package APKs take precedence; an unregistered self-package APK requires a live
`AppSession` from the same host peer or a known managed worker.

Each binding holds a lease on a persistent daemon connection. Status, acquire
and release use opcodes 34, 35 and 36; lease ownership belongs to that connection.
Bindings for the same package, declared process and APK generation share one host
worker. Disconnect releases its leases. The last release terminates and reaps
that owned child, with a bounded TERM-to-KILL fallback. A dead generation can
retain a releasable stale lease while a later acquire starts a fresh generation.

`MuplarServiceWorkerMain` creates the declared application and runs service
lifecycle on its main looper without creating an Activity or UI `AppSession`.
Application or main-looper lifecycle failure terminates the worker rather than
exposing a ready service or waiting on RPC calls that depend on the failed queue.
Terminal teardown now uses elfuse's sibling wake/join and thread-affine vCPU
cleanup before releasing mappings. A live-worker deferral ends the host process
with the guest status; this supersedes the earlier worker-only exit workaround.
The caller connects directly to the worker's native Binder RPC
endpoint and receives the service's actual Binder, including callbacks into the
caller. Binder objects are not forwarded through a broker between RPC sessions.

Clients share service instances and intent-filter binding groups. Last-client
unbind runs `onUnbind` and `onDestroy` before the lease is released. Worker death
reaches an already connected client through `onServiceDisconnected`; startup
failure uses `onBindingDied`. Failed connections remain registered until explicit
unbind, and a subsequent bind can create a new worker. Automatic reconnection is
not implemented.

## Boundaries

- Cross-package execution is limited to exported services without a declared
  permission. Secondary processes in the caller's own package are supported.
  `FLAG_ISOLATED_PROCESS` targets remain rejected because isolated Android UID
  identity is unavailable. A separate host process does not provide Android's
  caller-UID or permission model.
- Only the existing integer-flag `bindService` frontend overloads with
  `BIND_AUTO_CREATE` are implemented here. Additional binding modes, started or
  foreground service lifecycle, automatic restart/reconnection and full Context
  overload coverage remain open.
- Package visibility, dynamic enabled-state policy, Android caller-UID and
  permission enforcement remain broader runtime gaps. Worker endpoints are for
  private test instances. File-descriptor transfer and cross-session Binder
  forwarding remain outside the native adapter's scope.
- The former Launcher3 Quickstep special case no longer returns a successful bind
  without a callback or service. An unsupported target now fails explicitly.

## Reproduction and tests

Use the dedicated rootfs under `build/` and the optional native Binder RPC adapter
as described in [the transport decision](./binder-rpc.md). Build and stage the
bootstrap jar using `--no-sync`; do not update running user prefixes.

```sh
cmake --build build --target mup muplard
sh tools/build-art-bootstrap-jar.sh --no-sync
bash tests/assets/android-services/build-apk.sh
bash tests/assets/android-service-workers/build-apk.sh
python3 tests/android/worker_host.py
python3 tests/android/service_binding.py --sysroot build/opengapps/probe-rootfs
python3 tests/android/service_workers.py --sysroot build/opengapps/probe-rootfs
python3 platform/android-aarch64/compat/opengapps/probe-launch.py \
  --sysroot build/opengapps/probe-rootfs --timeout 90 --fresh-data --service-workers
```

The local real-ART fixture covers compiled manifest metadata; action/category,
resource-backed MIME/URI filters and negative matches; explicit/disabled queries;
unknown/disabled/remote-process rejection; implicit-bind validation; real Binder
transactions; shared/duplicate bindings; cancellation before creation; rapid
rebinding; retained-service onRebind and cached-Binder behavior; main/executor
callbacks; null binding; unbind and destruction.
Results and phase markers are saved under `build/android-service-test/`.

The separate worker fixture verifies independent application/static state and
manifest process identity, shared main/executor bindings, real Binder results and
callbacks, last-release lifecycle and host reaping, controlled worker death and
failed transactions, explicit fresh rebinding, remote null binding, and deliberate
application/`Service.onCreate` failures. Both startup-failure cases must deliver
`onBindingDied`, allow explicit unbind, exit nonzero and be reaped without
a native crash. The full fixture uses six worker generations. The runner
selects the crash-test host PID from its private daemon's generation records and
checks its parent before killing it; it never uses a guest-reported PID.
Results are saved under `build/android-service-worker-test/`.

The host-only `worker_host.py` regression uses a fake runner without ART. It
covers lease sharing and ownership, disconnect cleanup, stale dead generations,
registry preference, self-package authorization, path/symlink rejection and
TERM-to-KILL shutdown/reaping. Its logs/results use a private `build/wh-*/`
directory. Only build artifacts and the dedicated rootfs are staged.

## Play Store evidence and next dependency

The pinned fixture now resolves these real manifest components and attempts to
bind them:

- `com.google.android.gms/.ads.identifier.service.AdvertisingIdService`, requested
  by `com.google.android.gms.ads.identifier.service.START`, needs a cross-package
  worker.
- `com.android.vending/com.google.android.finsky.ipcservers.background.BackgroundGrpcServerAndroidService`,
  requested by `grpc.io.action.BIND`, needs its declared secondary process.

The November 29 probe retained `service_binding_rejections` and recorded worker
acquisitions, startup failures, readiness and service creation. That
worker-enabled probe (`--timeout 90`) creates Play Store's real
`BackgroundGrpcServerAndroidService` in `com.android.vending:background`; its log
shows `getDownloads()` calls. GMS application initialization fails with
`Must call PhenotypeFlag.init() first` before its advertising service is ready.
The GMS worker exits normally with status 1 and is reaped; the caller receives
an explicit `Worker exited before ready` failure.

The final probe ran for 90.08 seconds: the parent application/activity
complete creation, the main looper remains running, and no native crash or
pre-stop process exit is observed. The fresh 1080×1920 frame remains uniform
white. The guest reaches elfuse's 64-thread table limit, so the probe still fails
its acceptance check with `guest_thread_exhaustion=true`. All three worker
processes are reaped, and `service_worker_cleanup_timed_out=false`.

Earlier repeated worker-enabled observations also exposed an intermittent native
RPC connection thread-creation abort in `RpcSession::setupUnixDomainClient`,
followed by a signal-11 host exit during general guest teardown. Bounded daemon
cleanup also reached its deadline in an earlier aborted run. The final run does
not establish that those resource/teardown failures are fixed. The probe records elapsed observation
time and the cleanup flag alongside worker-log paths in
`build/opengapps/probe-result.json`.

The six-generation worker fixture, local service, Binder/Parcel, two-process RPC
and package regressions pass. Java/C++ builds and full CI formatting/cppcheck
checks pass. Sign-in, catalog and installation remain unverified, and
`play_store_support_verified` remains false.

The next dependencies are the actual GMS initialization/provider/module context
and handling the thread and resource failures exposed by real background work. A running
worker and successful service transactions do not establish visible Play Store
support.

## CPU budget and teardown follow-up — December 9, 2026

Worker bindings now share a Binder RPC session per endpoint while retaining
independent leases/death callbacks. Remote sessions use one incoming callback
worker. The fixture verifies Binder identity across the two client bindings and
reentrant callback transactions, alongside worker death/rebind and failure cases.
CPU `sysconf` queries in the ART preload shim honor the real guest affinity mask;
Java/native queries agree on one available CPU on the 10-CPU test host. Other
queries such as page size continue through libc. This is a process budget, not
new CPU-affinity enforcement or complete virtual CPU-topology emulation.

ART uses `-XX:ParallelGCThreads=2` and `-XX:ConcGCThreads=1`. The Hypervisor API
reports a 64-vCPU maximum, so this does not raise the guest's 64-thread capacity.
The updated 90.012-second Play Store probe has no native crash or worker cleanup
timeout, but still reaches the thread limit and retains the blank screen/GMS
initialization failure. See the [CPU/teardown milestone](./play-store.md) for
scope, the baseline comparison and remaining dependencies.

`tests/thread_teardown.py` compiles a static Linux guest with
`aarch64-linux-gnu-gcc` and tests normal exit and guest abort with blocked/running
siblings. Both preserve their expected host exit status without a host SIGSEGV.
Results are saved in `build/thread-teardown-test/result.json`.
