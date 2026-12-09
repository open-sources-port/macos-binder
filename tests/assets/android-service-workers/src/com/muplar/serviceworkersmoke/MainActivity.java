package com.muplar.serviceworkersmoke;

import android.app.Activity;
import android.app.Application;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Binder;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;
import android.os.RemoteException;
import java.io.File;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

public final class MainActivity extends Activity {
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService executor = Executors.newSingleThreadExecutor(
        task -> new Thread(task, "ServiceWorkerExecutor"));
    private final AtomicInteger callbackCalls = new AtomicInteger();
    private final ServiceConnection[] initial = new ServiceConnection[2];
    private final IBinder[] initialBinders = new IBinder[2];
    private final int[] initialCalls = new int[2];
    private volatile boolean failed;
    private volatile IBinder callbackTarget;
    private String initialInstance, killedInstance;
    private int disconnects, replacementConnections, nullCallbacks, brokenCallbacks, crashCallbacks;
    private enum Stage { INITIAL, CLEAN_RELEASE, KILL_BIND, WAIT_DEATH, REPLACEMENT, NULL_BIND, BROKEN_BIND, CRASH_BIND, FINISHED }
    private Stage stage = Stage.INITIAL;
    private interface Checked { void run() throws Exception; }

    private static final class Info {
        final String packageName, processName, instance;
        final int answer, pid, value, applications, creates, binds, unbinds;
        Info(Parcel reply) {
            answer = reply.readInt(); packageName = reply.readString(); processName = reply.readString();
            pid = reply.readInt(); value = reply.readInt(); applications = reply.readInt();
            creates = reply.readInt(); binds = reply.readInt(); unbinds = reply.readInt(); instance = reply.readString();
        }
    }

    private final Binder callback = new Binder() {
        { attachInterface(null, SharedState.CALLBACK_DESCRIPTOR); }
        @Override protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) throws RemoteException {
            if (code != SharedState.QUERY) return false;
            data.enforceInterface(SharedState.CALLBACK_DESCRIPTOR);
            int input = data.readInt();
            IBinder target = callbackTarget;
            SharedState.require(target != null, "callback has no reentrant target");
            verifyInfo(query(target));
            System.out.println("WORKER_REENTRANT_CALLBACK_PASS");
            callbackCalls.incrementAndGet();
            reply.writeNoException(); reply.writeInt(input * 2);
            reply.writeString(Application.getProcessName()); reply.writeInt(SharedState.value);
            return true;
        }
    };

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        check(() -> {
            phase("initial_clients");
            SharedState.require(SharedState.PACKAGE.equals(getPackageName()), "client package wrong");
            SharedState.require(SharedState.PACKAGE.equals(Application.getProcessName()), "client process name wrong");
            SharedState.require(SharedState.applicationCreates == 1, "client Application was not initialized once");
            SharedState.value = 91;
            bindInitial(0, false);
            bindInitial(1, true);
        });
    }

    private Intent intent() { return new Intent("com.muplar.serviceworkersmoke.BIND").setPackage(getPackageName()); }
    private ComponentName component(Class<?> cls) { return new ComponentName(getPackageName(), cls.getName()); }

    private void bindInitial(int index, boolean withExecutor) {
        AtomicBoolean returned = new AtomicBoolean();
        ServiceConnection connection = new ServiceConnection() {
            @Override public void onServiceConnected(ComponentName name, IBinder binder) {
                check(() -> {
                    SharedState.require(returned.get(), "worker callback ran inside bindService");
                    SharedState.require(withExecutor ? "ServiceWorkerExecutor".equals(Thread.currentThread().getName())
                        : Looper.myLooper() == Looper.getMainLooper(), "worker callback dispatch thread wrong");
                    main.post(() -> check(() -> initialConnected(index, name, binder)));
                });
            }
            @Override public void onServiceDisconnected(ComponentName name) { fail(new AssertionError("normal initial unbind reported disconnection")); }
            @Override public void onNullBinding(ComponentName name) { fail(new AssertionError("non-null worker reported null binding")); }
        };
        initial[index] = connection;
        boolean bound = withExecutor ? bindService(intent(), Context.BIND_AUTO_CREATE, executor, connection)
            : bindService(intent(), connection, Context.BIND_AUTO_CREATE);
        SharedState.require(bound, "remote worker bind rejected");
        returned.set(true);
    }

    private void initialConnected(int index, ComponentName name, IBinder binder) throws Exception {
        SharedState.require(stage == Stage.INITIAL && ++initialCalls[index] == 1, "initial worker callback duplicated/stale");
        SharedState.require(component(WorkerService.class).equals(name), "worker callback component wrong");
        Info info = query(binder);
        verifyInfo(info);
        if (initialInstance == null) initialInstance = info.instance;
        SharedState.require(initialInstance.equals(info.instance), "two clients did not share one worker service instance");
        initialBinders[index] = binder;
        if (initialCalls[0] != 1 || initialCalls[1] != 1) return;
        SharedState.require(initialBinders[0] == initialBinders[1],
            "two bindings did not share a Binder RPC session");
        verifyCallback(initialBinders[0]);
        System.out.println("WORKER_TWO_CLIENTS_CONNECTED instance=" + initialInstance + " process=" + info.processName + " guest_pid=" + info.pid);
        unbindService(initial[0]);
        main.postDelayed(() -> check(() -> {
            Info kept = query(initialBinders[1]);
            verifyInfo(kept);
            SharedState.require(initialInstance.equals(kept.instance) && kept.unbinds == 0,
                "worker was unbound or replaced while a client remained");
            stage = Stage.CLEAN_RELEASE;
            unbindService(initial[1]);
            System.out.println("WORKER_CLEAN_RELEASED instance=" + initialInstance);
            waitForGate(new File(getFilesDir(), "continue-after-clean"), android.os.SystemClock.uptimeMillis() + 60000);
        }), 100);
    }

    private void waitForGate(File gate, long deadline) {
        if (failed) return;
        if (gate.isFile()) { check(this::bindForKill); return; }
        if (android.os.SystemClock.uptimeMillis() >= deadline) { fail(new AssertionError("host did not confirm clean worker release")); return; }
        main.postDelayed(() -> waitForGate(gate, deadline), 50);
    }

    private void bindForKill() {
        phase("death"); stage = Stage.KILL_BIND;
        AtomicBoolean returned = new AtomicBoolean();
        ServiceConnection connection = new ServiceConnection() {
            private IBinder deadBinder;
            private int connected;
            @Override public void onServiceConnected(ComponentName name, IBinder binder) {
                check(() -> {
                    SharedState.require(returned.get() && Looper.myLooper() == Looper.getMainLooper(), "kill binding callback dispatch wrong");
                    SharedState.require(stage == Stage.KILL_BIND && ++connected == 1, "kill binding unexpectedly reconnected");
                    Info info = query(binder); verifyInfo(info);
                    SharedState.require(!initialInstance.equals(info.instance), "cleanly released worker was reused");
                    killedInstance = info.instance; deadBinder = binder; stage = Stage.WAIT_DEATH;
                    System.out.println("WORKER_READY_FOR_KILL instance=" + killedInstance + " process=" + info.processName + " guest_pid=" + info.pid);
                });
            }
            @Override public void onServiceDisconnected(ComponentName name) {
                check(() -> {
                    SharedState.require(stage == Stage.WAIT_DEATH && ++disconnects == 1, "unexpected/duplicate worker disconnection");
                    SharedState.require(Looper.myLooper() == Looper.getMainLooper(), "worker disconnection off main looper");
                    SharedState.require(component(WorkerService.class).equals(name), "disconnected component wrong");
                    try { query(deadBinder); throw new AssertionError("dead worker accepted transaction"); }
                    catch (RemoteException expected) {}
                    SharedState.require(!deadBinder.isBinderAlive(), "dead worker still reported alive");
                    System.out.println("WORKER_DEATH_OBSERVED instance=" + killedInstance);
                    unbindService(this);
                    main.post(() -> check(MainActivity.this::bindReplacement));
                });
            }
            @Override public void onNullBinding(ComponentName name) { fail(new AssertionError("kill binding unexpectedly null")); }
        };
        SharedState.require(bindService(intent(), connection, Context.BIND_AUTO_CREATE), "second worker bind rejected");
        returned.set(true);
    }

    private void bindReplacement() {
        phase("replacement"); stage = Stage.REPLACEMENT;
        AtomicBoolean returned = new AtomicBoolean();
        ServiceConnection replacement = new ServiceConnection() {
            @Override public void onServiceConnected(ComponentName name, IBinder binder) {
                check(() -> {
                    SharedState.require(returned.get() && Looper.myLooper() == Looper.getMainLooper(), "replacement callback dispatch wrong");
                    SharedState.require(stage == Stage.REPLACEMENT && ++replacementConnections == 1, "replacement callback duplicated");
                    Info info = query(binder); verifyInfo(info);
                    SharedState.require(!initialInstance.equals(info.instance) && !killedInstance.equals(info.instance), "dead service instance was reused");
                    verifyCallback(binder);
                    System.out.println("WORKER_REBOUND instance=" + info.instance + " process=" + info.processName + " guest_pid=" + info.pid);
                    unbindService(this);
                    System.out.println("WORKER_FINAL_RELEASED instance=" + info.instance);
                    main.post(() -> check(MainActivity.this::bindNullWorker));
                });
            }
            @Override public void onServiceDisconnected(ComponentName name) { fail(new AssertionError("normal replacement unbind reported disconnection")); }
            @Override public void onNullBinding(ComponentName name) { fail(new AssertionError("replacement unexpectedly null")); }
        };
        SharedState.require(bindService(intent(), replacement, Context.BIND_AUTO_CREATE), "replacement worker bind rejected");
        returned.set(true);
    }

    private void bindNullWorker() {
        phase("null_worker"); stage = Stage.NULL_BIND;
        AtomicBoolean returned = new AtomicBoolean();
        ServiceConnection connection = new ServiceConnection() {
            @Override public void onServiceConnected(ComponentName name, IBinder binder) { fail(new AssertionError("null worker connected with a Binder")); }
            @Override public void onServiceDisconnected(ComponentName name) { fail(new AssertionError("null worker unbind reported disconnection")); }
            @Override public void onNullBinding(ComponentName name) {
                check(() -> {
                    SharedState.require(returned.get() && Looper.myLooper() == Looper.getMainLooper(), "null worker callback dispatch wrong");
                    SharedState.require(stage == Stage.NULL_BIND && ++nullCallbacks == 1, "null worker callback duplicated");
                    SharedState.require(component(NullWorkerService.class).equals(name), "null worker component wrong");
                    unbindService(this);
                    System.out.println("WORKER_NULL_RELEASED");
                    main.post(() -> check(MainActivity.this::bindBrokenWorker));
                });
            }
        };
        SharedState.require(bindService(new Intent().setComponent(component(NullWorkerService.class)), connection, Context.BIND_AUTO_CREATE), "null worker bind rejected");
        returned.set(true);
    }

    private void bindBrokenWorker() {
        phase("broken_worker"); stage = Stage.BROKEN_BIND;
        AtomicBoolean returned = new AtomicBoolean();
        ServiceConnection connection = new ServiceConnection() {
            @Override public void onServiceConnected(ComponentName name, IBinder binder) { fail(new AssertionError("broken worker connected after Application failure")); }
            @Override public void onNullBinding(ComponentName name) { fail(new AssertionError("Application failure masqueraded as null binding")); }
            @Override public void onServiceDisconnected(ComponentName name) { fail(new AssertionError("never-connected broken worker reported disconnection")); }
            @Override public void onBindingDied(ComponentName name) {
                check(() -> {
                    SharedState.require(returned.get() && Looper.myLooper() == Looper.getMainLooper(), "broken worker failure callback dispatch wrong");
                    SharedState.require(stage == Stage.BROKEN_BIND && ++brokenCallbacks == 1, "broken worker failure callback duplicated");
                    SharedState.require(component(BrokenWorkerService.class).equals(name), "broken worker failure component wrong");
                    unbindService(this);
                    System.out.println("WORKER_BROKEN_FAILED");
                    main.post(() -> check(MainActivity.this::bindCrashWorker));
                });
            }
        };
        System.out.println("WORKER_BROKEN_REQUESTED");
        SharedState.require(bindService(new Intent().setComponent(component(BrokenWorkerService.class)), connection, Context.BIND_AUTO_CREATE), "broken worker bind was not accepted for asynchronous startup");
        returned.set(true);
    }

    private void bindCrashWorker() {
        phase("crash_worker"); stage = Stage.CRASH_BIND;
        AtomicBoolean returned = new AtomicBoolean();
        ServiceConnection connection = new ServiceConnection() {
            @Override public void onServiceConnected(ComponentName name, IBinder binder) { fail(new AssertionError("worker connected after Service.onCreate failure")); }
            @Override public void onNullBinding(ComponentName name) { fail(new AssertionError("Service.onCreate failure masqueraded as null binding")); }
            @Override public void onServiceDisconnected(ComponentName name) { fail(new AssertionError("never-connected crashing service reported disconnection")); }
            @Override public void onBindingDied(ComponentName name) {
                check(() -> {
                    SharedState.require(returned.get() && Looper.myLooper() == Looper.getMainLooper(), "service failure callback dispatch wrong");
                    SharedState.require(stage == Stage.CRASH_BIND && ++crashCallbacks == 1, "service failure callback duplicated");
                    SharedState.require(component(CrashWorkerService.class).equals(name), "service failure component wrong");
                    unbindService(this); stage = Stage.FINISHED;
                    SharedState.require(callbackCalls.get() == 2 && disconnects == 1 && replacementConnections == 1 && nullCallbacks == 1
                        && brokenCallbacks == 1 && crashCallbacks == 1, "worker callback/failure counts wrong");
                    SharedState.require(SharedState.value == 91 && SharedState.serviceCreates == 0,
                        "worker service/statics leaked into client");
                    executor.shutdown();
                    System.out.println("WORKER_CRASH_FAILED");
                    System.out.println("SERVICE_WORKERS_SMOKE_PASS process=separate callbacks=remote death=observed rebound=fresh null=delivered startup_failure=rejected lifecycle_failure=rejected");
                });
            }
        };
        System.out.println("WORKER_CRASH_REQUESTED");
        SharedState.require(bindService(new Intent().setComponent(component(CrashWorkerService.class)), connection, Context.BIND_AUTO_CREATE), "crashing worker bind was not accepted for asynchronous creation");
        returned.set(true);
    }

    private static Info query(IBinder binder) throws RemoteException {
        SharedState.require(binder != null, "worker Binder missing");
        Parcel data = Parcel.obtain(binder), reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(SharedState.DESCRIPTOR); data.writeInt(21);
            SharedState.require(binder.transact(SharedState.QUERY, data, reply, 0), "worker transaction not dispatched");
            reply.readException(); return new Info(reply);
        } finally { data.recycle(); reply.recycle(); }
    }
    private static void verifyInfo(Info info) {
        SharedState.require(info.answer == 42 && SharedState.PACKAGE.equals(info.packageName), "worker result/package wrong");
        SharedState.require((SharedState.PACKAGE + ":worker").equals(info.processName), "worker process name wrong");
        SharedState.require(info.value == 23 && info.applications == 1 && info.creates == 1 && info.binds == 1,
            "worker Application/service initialization or binding not shared");
        SharedState.require(info.instance != null && !info.instance.isEmpty(), "worker instance token missing");
        SharedState.require(SharedState.value == 91 && SharedState.serviceCreates == 0, "client and worker shared statics");
    }
    private void verifyCallback(IBinder binder) throws RemoteException {
        Parcel data = Parcel.obtain(binder), reply = Parcel.obtain();
        callbackTarget = binder;
        try {
            data.writeInterfaceToken(SharedState.DESCRIPTOR); data.writeStrongBinder(callback);
            SharedState.require(binder.transact(SharedState.CALLBACK, data, reply, 0), "remote callback operation failed");
            reply.readException(); SharedState.require(reply.readInt() == 42, "remote callback result wrong");
        } finally { callbackTarget = null; data.recycle(); reply.recycle(); }
    }
    private void check(Checked action) {
        if (failed) return;
        try { action.run(); } catch (Throwable error) { fail(error); }
    }
    private void fail(Throwable error) {
        if (failed) return;
        failed = true; error.printStackTrace();
        System.out.println("SERVICE_WORKERS_SMOKE_FAIL " + error);
        executor.shutdown();
    }
    private static void phase(String name) { System.out.println("SERVICE_WORKERS_SMOKE_PHASE " + name); }
}
