package com.muplar.servicesmoke;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.pm.ServiceInfo;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class MainActivity extends Activity {
    private static final String ACTION = "com.muplar.servicesmoke.BIND";
    private static final String DATA_ACTION = "com.muplar.servicesmoke.DATA";
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService executor = Executors.newSingleThreadExecutor(
        task -> new Thread(task, "ServiceBindingExecutor"));
    private volatile boolean failed;
    private int firstCallbacks, secondCallbacks, executorCallbacks, nullCallbacks, rapidCallbacks, retainedBindingCallbacks, unknownCallbacks;
    private int pairCallbacks;
    private IBinder sharedBinder;
    private ServiceConnection first, second;

    private interface Checked { void run() throws Exception; }
    private interface Condition { boolean ready(); }

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        check(() -> {
            phase("discovery");
            verifyDiscovery();
            phase("rejected_bindings");
            verifyRejectedBindings();
            main.post(() -> check(this::cancelBeforeCreation));
        });
    }

    private Intent bindingIntent() { return new Intent(ACTION).setPackage(getPackageName()); }
    private ComponentName component(Class<?> type) { return new ComponentName(getPackageName(), type.getName()); }

    private void verifyDiscovery() throws PackageManager.NameNotFoundException {
        PackageManager pm = getPackageManager();
        ComponentName target = component(TargetService.class);
        ServiceInfo info = pm.getServiceInfo(target, PackageManager.GET_META_DATA);
        require(TargetService.class.getName().equals(info.name), "component class missing");
        require(getPackageName().equals(info.packageName), "component package missing");
        require(info.enabled && info.exported, "manifest enabled/exported flags lost");
        require(info.applicationInfo != null && info.applicationInfo.sourceDir.endsWith(".apk"), "service APK missing");
        require(info.metaData != null && info.metaData.getInt("service.answer") == 42, "service metadata missing");
        require(pm.getServiceInfo(target, 0).metaData == null, "metadata flags ignored");
        List<ResolveInfo> matches = pm.queryIntentServices(bindingIntent(), PackageManager.GET_META_DATA);
        require(matches.size() == 1 && target.getClassName().equals(matches.get(0).serviceInfo.name), "action/package discovery failed");
        require(matches.get(0).serviceInfo.metaData.getInt("service.answer") == 42, "query metadata missing");
        List<ResolveInfo> filtered = pm.queryIntentServices(bindingIntent(), PackageManager.GET_RESOLVED_FILTER);
        require(filtered.size() == 1 && filtered.get(0).filter != null
            && filtered.get(0).filter.hasAction(ACTION), "resolved filter flag lost or treated as signer request");
        filtered.get(0).filter.addCategory("com.muplar.servicesmoke.UNKNOWN");
        require(pm.queryIntentServices(bindingIntent().addCategory("com.muplar.servicesmoke.UNKNOWN"), 0).isEmpty(),
            "returned filter mutated cached matching state");
        ResolveInfo resolved = pm.resolveService(bindingIntent(), 0);
        require(resolved != null && target.getClassName().equals(resolved.serviceInfo.name), "service resolution failed");
        require(pm.queryIntentServices(new Intent().setComponent(target), 0).size() == 1, "explicit discovery failed");
        require(pm.queryIntentServices(bindingIntent().addCategory("com.muplar.servicesmoke.CATEGORY"), 0).size() == 1, "declared category rejected");
        require(pm.queryIntentServices(bindingIntent().addCategory("com.muplar.servicesmoke.UNKNOWN"), 0).isEmpty(), "unknown category matched");
        require(pm.queryIntentServices(new Intent(ACTION).setPackage("com.muplar.absent"), 0).isEmpty(), "package restriction ignored");
        Intent unknown = new Intent("com.muplar.servicesmoke.UNKNOWN").setPackage(getPackageName());
        require(pm.queryIntentServices(unknown, 0).isEmpty() && pm.resolveService(unknown, 0) == null, "unknown action fabricated a service");
        Intent data = new Intent(DATA_ACTION).setPackage(getPackageName())
            .setDataAndType(Uri.parse("muplar://endpoint/bind/item"), "application/x-muplar");
        require(pm.queryIntentServices(data, 0).size() == 1, "URI/MIME filter did not match");
        require(pm.queryIntentServices(new Intent(data).setDataAndType(data.getData(), "text/plain"), 0).isEmpty(), "MIME restriction ignored");
        require(pm.queryIntentServices(new Intent(data).setDataAndType(Uri.parse("other://endpoint/bind/item"), "application/x-muplar"), 0).isEmpty(), "scheme restriction ignored");
        require(pm.queryIntentServices(new Intent(data).setDataAndType(Uri.parse("muplar://other/bind/item"), "application/x-muplar"), 0).isEmpty(), "authority restriction ignored");
        require(pm.queryIntentServices(new Intent(data).setDataAndType(Uri.parse("muplar://endpoint/unrelated"), "application/x-muplar"), 0).isEmpty(), "path restriction ignored");
        Intent resource = new Intent("com.muplar.servicesmoke.RESOURCE")
            .setPackage(getPackageName()).addCategory("com.muplar.servicesmoke.RESOURCE_CATEGORY")
            .setDataAndType(Uri.parse("muplar-res://resource-endpoint/resource-bind/item"), "application/x-muplar-resource");
        List<ResolveInfo> resourceMatches = pm.queryIntentServices(resource, 0);
        require(resourceMatches.size() == 1 && target.getClassName().equals(resourceMatches.get(0).serviceInfo.name), "resource-backed filter failed");
        require(pm.resolveService(resource, 0) != null, "resource-backed service did not resolve");
        require(pm.queryIntentServices(new Intent(resource).setDataAndType(resource.getData(), "text/plain"), 0).isEmpty(), "resource-backed MIME restriction ignored");
        require(pm.queryIntentServices(new Intent(resource).setDataAndType(Uri.parse("other://resource-endpoint/resource-bind/item"), "application/x-muplar-resource"), 0).isEmpty(), "resource-backed scheme restriction ignored");
        require(pm.queryIntentServices(new Intent(resource).setDataAndType(Uri.parse("muplar-res://other/resource-bind/item"), "application/x-muplar-resource"), 0).isEmpty(), "resource-backed authority restriction ignored");
        require(pm.queryIntentServices(new Intent(resource).setDataAndType(Uri.parse("muplar-res://resource-endpoint/unrelated"), "application/x-muplar-resource"), 0).isEmpty(), "resource-backed path restriction ignored");
        Intent disabled = new Intent().setComponent(component(DisabledService.class));
        require(pm.queryIntentServices(disabled, 0).isEmpty() && pm.resolveService(disabled, 0) == null, "disabled service resolved");
        List<ResolveInfo> disabledMatches = pm.queryIntentServices(disabled, PackageManager.MATCH_DISABLED_COMPONENTS);
        require(disabledMatches.size() == 1 && !disabledMatches.get(0).serviceInfo.enabled, "disabled query flag ignored");
    }

    private ServiceConnection unexpectedConnection() {
        return new ServiceConnection() {
            @Override public void onServiceConnected(ComponentName name, IBinder binder) {
                unknownCallbacks++;
                fail(new AssertionError("rejected binding delivered a callback"));
            }
            @Override public void onServiceDisconnected(ComponentName name) {
                fail(new AssertionError("rejected binding disconnected"));
            }
            @Override public void onNullBinding(ComponentName name) {
                fail(new AssertionError("rejected binding reported null binding"));
            }
        };
    }

    private void verifyRejectedBindings() {
        ServiceConnection unknown = unexpectedConnection();
        try {
            bindService(new Intent(ACTION), unknown, Context.BIND_AUTO_CREATE);
            throw new AssertionError("implicit binding without a package was accepted");
        } catch (IllegalArgumentException expected) {}
        require(!bindService(new Intent("com.muplar.servicesmoke.UNKNOWN").setPackage(getPackageName()), unknown, Context.BIND_AUTO_CREATE), "unknown bind reported success");
        try { unbindService(unknown); throw new AssertionError("unknown unbind accepted"); }
        catch (IllegalArgumentException expected) {}
        require(!bindService(new Intent().setComponent(component(DisabledService.class)), unexpectedConnection(), Context.BIND_AUTO_CREATE), "disabled bind reported success");
        require(!bindService(new Intent().setComponent(component(RemoteProcessService.class)), unexpectedConnection(), Context.BIND_AUTO_CREATE), "remote-process service silently hosted locally");
    }

    private void cancelBeforeCreation() {
        phase("cancel_before_creation");
        TargetService.reset();
        ServiceConnection cancelled = unexpectedConnection();
        require(bindService(bindingIntent(), cancelled, Context.BIND_AUTO_CREATE), "cancellable bind rejected");
        unbindService(cancelled);
        main.postDelayed(() -> check(() -> {
            require(TargetService.created == 0 && TargetService.bound == 0
                && TargetService.unbound == 0 && TargetService.destroyed == 0,
                "bind cancelled before dispatch still executed service lifecycle");
            require(unknownCallbacks == 0, "cancelled binding delivered callback");
            rapidRebind();
        }), 100);
    }

    private void rapidRebind() {
        phase("rapid_rebind");
        TargetService.reset();
        ServiceConnection cancelled = unexpectedConnection();
        require(bindService(bindingIntent(), cancelled, Context.BIND_AUTO_CREATE), "rapid first bind rejected");
        unbindService(cancelled);
        final boolean[] returned = {false};
        ServiceConnection replacement = new ServiceConnection() {
            @Override public void onServiceConnected(ComponentName name, IBinder binder) {
                check(() -> {
                    require(returned[0], "rapid replacement callback ran inside bindService");
                    require(Looper.myLooper() == Looper.getMainLooper(), "rapid callback off main looper");
                    require(++rapidCallbacks == 1, "rapid replacement callback duplicated");
                    require(TargetService.created == 1 && TargetService.bound == 1, "rapid replacement created stale/duplicate service");
                    require(component(TargetService.class).equals(name), "rapid replacement component wrong");
                    verifyAnswer(binder);
                    unbindService(this);
                    await(() -> TargetService.unbound == 1 && TargetService.destroyed == 1, MainActivity.this::bindTwoConnections);
                });
            }
            @Override public void onServiceDisconnected(ComponentName name) { fail(new AssertionError("rapid unbind disconnected")); }
        };
        require(bindService(bindingIntent(), replacement, Context.BIND_AUTO_CREATE), "rapid replacement bind rejected");
        returned[0] = true;
    }

    private void bindTwoConnections() {
        phase("two_connections");
        TargetService.reset();
        final boolean[] firstReturned = {false}, secondReturned = {false};
        first = new ServiceConnection() {
            @Override public void onServiceConnected(ComponentName name, IBinder binder) {
                check(() -> {
                    require(firstReturned[0], "first callback ran inside bindService");
                    require(++firstCallbacks == 1, "same connection redelivered");
                    pairConnected(name, binder);
                });
            }
            @Override public void onServiceDisconnected(ComponentName name) { fail(new AssertionError("normal unbind disconnected first")); }
        };
        second = new ServiceConnection() {
            @Override public void onServiceConnected(ComponentName name, IBinder binder) {
                check(() -> {
                    require(secondReturned[0], "second callback ran inside bindService");
                    require(++secondCallbacks == 1, "second connection redelivered");
                    pairConnected(name, binder);
                });
            }
            @Override public void onServiceDisconnected(ComponentName name) { fail(new AssertionError("normal unbind disconnected second")); }
        };
        require(bindService(bindingIntent(), first, Context.BIND_AUTO_CREATE), "first bind rejected");
        firstReturned[0] = true;
        require(bindService(bindingIntent(), first, Context.BIND_AUTO_CREATE), "duplicate bind rejected");
        require(bindService(bindingIntent(), second, Context.BIND_AUTO_CREATE), "second bind rejected");
        secondReturned[0] = true;
    }

    private void pairConnected(ComponentName name, IBinder binder) throws Exception {
        require(Looper.myLooper() == Looper.getMainLooper(), "default callback off main looper");
        require(component(TargetService.class).equals(name), "callback component wrong");
        require(binder != null, "null service binder");
        if (sharedBinder == null) sharedBinder = binder;
        else require(sharedBinder == binder, "connections did not share Binder identity");
        verifyAnswer(binder);
        if (++pairCallbacks != 2) return;
        require(TargetService.created == 1 && TargetService.bound == 1, "duplicate service creation/onBind");
        unbindService(first);
        main.postDelayed(() -> check(() -> {
            require(TargetService.unbound == 0 && TargetService.destroyed == 0, "service stopped with live connection");
            unbindService(second);
            await(() -> TargetService.unbound == 1 && TargetService.destroyed == 1, this::bindWithExecutor);
        }), 100);
    }

    private void bindWithExecutor() {
        phase("executor");
        TargetService.reset();
        final java.util.concurrent.atomic.AtomicBoolean returned = new java.util.concurrent.atomic.AtomicBoolean();
        ServiceConnection connection = new ServiceConnection() {
            @Override public void onServiceConnected(ComponentName name, IBinder binder) {
                check(() -> {
                    require(returned.get(), "executor callback ran inside bindService");
                    require(Thread.currentThread().getName().equals("ServiceBindingExecutor"), "callback ignored supplied executor");
                    require(++executorCallbacks == 1, "executor callback duplicated");
                    require(binder != sharedBinder, "destroyed service instance was reused");
                    verifyAnswer(binder);
                    main.post(() -> check(() -> {
                        require(TargetService.created == 1 && TargetService.bound == 1, "executor bind lifecycle wrong");
                        unbindService(this);
                        await(() -> TargetService.unbound == 1 && TargetService.destroyed == 1, () -> cycleBindingWhileAlive(true));
                    }));
                });
            }
            @Override public void onServiceDisconnected(ComponentName name) { fail(new AssertionError("normal unbind disconnected executor")); }
        };
        require(bindService(bindingIntent(), Context.BIND_AUTO_CREATE, executor, connection), "executor bind rejected");
        returned.set(true);
    }

    private void cycleBindingWhileAlive(boolean requestRebind) {
        phase(requestRebind ? "on_rebind" : "cached_binding");
        TargetService.reset();
        TargetService.requestRebind = requestRebind;
        final IBinder[] initialBinder = {null};
        final int[] callbacks = {0, 0};
        final ServiceConnection[] connections = new ServiceConnection[2];
        class InitialConnection implements ServiceConnection {
            private final int index;
            InitialConnection(int index) { this.index = index; }
            @Override public void onServiceConnected(ComponentName name, IBinder binder) {
                check(() -> {
                    require(Looper.myLooper() == Looper.getMainLooper(), "retained binding callback off main");
                    require(++callbacks[index] == 1, "retained binding initial callback duplicated");
                    require(component(TargetService.class).equals(name), "retained binding component wrong");
                    if (index == 0) initialBinder[0] = binder;
                    verifyAnswer(binder);
                    if (callbacks[0] != 1 || callbacks[1] != 1) return;
                    require(TargetService.created == 1 && TargetService.bound == 2,
                        "different filters did not share one service with two onBind calls");
                    unbindService(connections[0]);
                    await(() -> TargetService.unbound == 1,
                        () -> reconnectWhileAlive(connections[1], initialBinder[0], requestRebind));
                });
            }
            @Override public void onServiceDisconnected(ComponentName name) { fail(new AssertionError("retained initial binding disconnected")); }
        }
        connections[0] = new InitialConnection(0);
        connections[1] = new InitialConnection(1);
        Intent keeper = new Intent(DATA_ACTION).setPackage(getPackageName())
            .setDataAndType(Uri.parse("muplar://endpoint/bind/item"), "application/x-muplar");
        require(bindService(bindingIntent(), connections[0], Context.BIND_AUTO_CREATE), "retained primary bind rejected");
        require(bindService(keeper, connections[1], Context.BIND_AUTO_CREATE), "retained keeper bind rejected");
    }

    private void reconnectWhileAlive(ServiceConnection keeper, IBinder original, boolean requestRebind) {
        require(TargetService.destroyed == 0 && TargetService.created == 1,
            "service destroyed while another filter remained bound");
        final boolean[] returned = {false};
        ServiceConnection replacement = new ServiceConnection() {
            private int callbacks;
            @Override public void onServiceConnected(ComponentName name, IBinder binder) {
                check(() -> {
                    require(returned[0], "retained replacement callback ran inside bindService");
                    require(Looper.myLooper() == Looper.getMainLooper(), "retained replacement callback off main");
                    require(++callbacks == 1, "retained replacement callback duplicated");
                    require(binder == original, "retained filter lost cached Binder identity");
                    require(TargetService.bound == 2, "retained filter invoked onBind again");
                    require(TargetService.rebound == (requestRebind ? 1 : 0), "onRebind count wrong");
                    if (requestRebind) require(ACTION.equals(TargetService.lastReboundAction), "onRebind received the wrong filter intent");
                    verifyAnswer(binder);
                    retainedBindingCallbacks++;
                    unbindService(this);
                    unbindService(keeper);
                    await(() -> TargetService.unbound == 3 && TargetService.destroyed == 1,
                        () -> { if (requestRebind) cycleBindingWhileAlive(false); else bindNullService(); });
                });
            }
            @Override public void onServiceDisconnected(ComponentName name) { fail(new AssertionError("retained replacement unbind disconnected")); }
        };
        require(bindService(bindingIntent(), replacement, Context.BIND_AUTO_CREATE), "retained replacement bind rejected");
        returned[0] = true;
    }

    private void bindNullService() {
        phase("null_binding");
        final boolean[] returned = {false};
        ServiceConnection connection = new ServiceConnection() {
            @Override public void onServiceConnected(ComponentName name, IBinder binder) { fail(new AssertionError("null binder delivered as connected")); }
            @Override public void onServiceDisconnected(ComponentName name) { fail(new AssertionError("null binding disconnected")); }
            @Override public void onNullBinding(ComponentName name) {
                check(() -> {
                    require(returned[0], "null callback ran inside bindService");
                    require(++nullCallbacks == 1, "null binding callback duplicated");
                    require(Looper.myLooper() == Looper.getMainLooper(), "null callback off main looper");
                    require(component(NullBindingService.class).equals(name), "null callback component wrong");
                    require(NullBindingService.created == 1 && NullBindingService.bound == 1, "null-binding lifecycle wrong");
                    unbindService(this);
                    await(() -> NullBindingService.unbound == 1 && NullBindingService.destroyed == 1, MainActivity.this::pass);
                });
            }
        };
        require(bindService(new Intent().setComponent(component(NullBindingService.class)), connection, Context.BIND_AUTO_CREATE), "null binding rejected");
        returned[0] = true;
    }

    private static void verifyAnswer(IBinder binder) throws Exception {
        require(TargetService.DESCRIPTOR.equals(binder.getInterfaceDescriptor()), "service Binder descriptor missing");
        Parcel data = Parcel.obtain(binder), reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(TargetService.DESCRIPTOR);
            data.writeInt(21);
            require(binder.transact(TargetService.TRANSACTION_ANSWER, data, reply, 0), "service transaction not dispatched");
            reply.readException();
            require(reply.readInt() == 42, "service transaction result fabricated/wrong");
        } finally { data.recycle(); reply.recycle(); }
    }

    private void await(Condition condition, Checked next) { await(condition, next, android.os.SystemClock.uptimeMillis() + 5000); }
    private void await(Condition condition, Checked next, long deadline) {
        if (failed) return;
        if (condition.ready()) { check(next); return; }
        if (android.os.SystemClock.uptimeMillis() >= deadline) { fail(new AssertionError("service lifecycle did not complete")); return; }
        main.postDelayed(() -> await(condition, next, deadline), 25);
    }
    private void pass() {
        require(firstCallbacks == 1 && secondCallbacks == 1 && executorCallbacks == 1 && nullCallbacks == 1 && rapidCallbacks == 1 && retainedBindingCallbacks == 2, "callback counts wrong");
        require(unknownCallbacks == 0 && DisabledService.created == 0 && RemoteProcessService.created == 0, "rejected service executed");
        executor.shutdown();
        System.out.println("SERVICE_BINDING_SMOKE_PASS discovery=manifest callbacks=async lifecycle=real null_binding=delivered");
    }
    private void check(Checked action) {
        if (failed) return;
        try { action.run(); } catch (Throwable error) { fail(error); }
    }
    private void fail(Throwable error) {
        if (failed) return;
        failed = true;
        error.printStackTrace();
        System.out.println("SERVICE_BINDING_SMOKE_FAIL " + error);
        executor.shutdown();
    }
    private static void phase(String name) { System.out.println("SERVICE_BINDING_SMOKE_PHASE " + name); }
    static void require(boolean condition, String message) { if (!condition) throw new AssertionError(message); }
}
