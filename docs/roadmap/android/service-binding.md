# Manifest service discovery and local binding

Milestone, November 28, 2026: service queries now resolve installed manifest
components, and auto-created services in the calling application's current
process execute a real lifecycle. This is a limited service runtime; it does not
start a second application or process.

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

## Boundaries

- Cross-package services and manifest-declared secondary/isolated processes are
  rejected before instantiation. They require a separate service-worker runtime.
- Only the existing integer-flag `bindService` frontend overloads with
  `BIND_AUTO_CREATE` are implemented here. Additional binding modes, started or
  foreground service lifecycle, process restart/reconnection and full Context
  overload coverage remain open.
- Package visibility, dynamic enabled-state policy, Android caller-UID and
  permission enforcement remain broader runtime gaps. Local service execution is
  limited to the caller's own package; it is not an authorization model for
  executing another package inside the caller.
- The former Launcher3 Quickstep special case no longer returns a successful bind
  without a callback or service. An unsupported target now fails explicitly.

## Reproduction and tests

Use the dedicated rootfs under `build/` and the optional native Binder RPC adapter
as described in [the transport decision](./binder-rpc.md). Build and stage the
bootstrap jar using `--no-sync`; do not update running user prefixes.

```sh
sh tools/build-art-bootstrap-jar.sh --no-sync
bash tests/assets/android-services/build-apk.sh
python3 tests/android/service_binding.py --sysroot build/opengapps/probe-rootfs
python3 platform/android-aarch64/compat/opengapps/probe-launch.py \
  --sysroot build/opengapps/probe-rootfs --timeout 90 --fresh-data
```

The real-ART fixture covers compiled manifest metadata; action/category,
resource-backed MIME/URI filters and negative matches; explicit/disabled queries;
unknown/disabled/remote-process rejection; implicit-bind validation; real Binder
transactions; shared/duplicate bindings; cancellation before creation; rapid
rebinding; retained-service onRebind and cached-Binder behavior; main/executor
callbacks; null binding; unbind and destruction.
Results and phase markers are saved under `build/android-service-test/`.

## Play Store evidence and next dependency

The pinned fixture now resolves these real manifest components and attempts to
bind them:

- `com.google.android.gms/.ads.identifier.service.AdvertisingIdService`, requested
  by `com.google.android.gms.ads.identifier.service.START`, needs a cross-package
  worker.
- `com.android.vending/com.google.android.finsky.ipcservers.background.BackgroundGrpcServerAndroidService`,
  requested by `grpc.io.action.BIND`, needs its declared secondary process.

The probe records distinct rejected bindings in `service_binding_rejections`.
Resolution does not imply that either service is running. The current store
screen remains blank; sign-in, catalog and install support remain unverified.

Next, implement an isolated service-worker entry point and host-managed process
startup, beginning with the small `:worker` test service. Connect it through the
existing native Binder RPC transport and verify callback, unbind, worker death
and process identity before attempting the real Play Store/GMS components.
Running these components inside the caller would conceal the process dependency.

The latest 90-second Play Store observation completes application/activity
creation and retains a running main looper without a native crash or thread-table
exhaustion. Its fresh 1080×1920 frame remains uniform white. Existing package and
Binder regressions and an isolated Launcher startup/frame check pass. Java
bootstrap compilation, full CI formatting/cppcheck, fixture shell syntax and
`git diff --check` pass. Only build artifacts and the dedicated rootfs were staged.
