package com.muplar.runtime;

import android.app.Application;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.os.Binder;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;
import android.os.RemoteException;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** One ART process for an explicitly selected package/manifest process. */
public final class MuplarServiceWorkerMain {
    static final String DESCRIPTOR = "com.muplar.runtime.IServiceWorker";
    static final int BIND = IBinder.FIRST_CALL_TRANSACTION;
    static final int UNBIND = BIND + 1;

    public static void main(String[] args) {
        try { run(args); }
        catch (Throwable error) {
            System.err.println("[Muplar/Worker] startup failed: " + error);
            error.printStackTrace(System.err);
            // ART/library threads may otherwise retain a process whose main thread failed.
            System.exit(1);
        }
    }

    private static void run(String[] args) throws Exception {
        if (args.length != 4) throw new IllegalArgumentException("APK/package/process/socket required");
        String apk = args[0], pkg = args[1], process = args[2], socket = args[3];
        System.setProperty("muplar.process.name", process);
        ArtApkMain.relaxHiddenApiChecks();
        ArtApkMain.loadFrameworkNativeRuntime();
        ArtApkMain.loadRuntimeShim();
        ArtApkMain.loadSystemFontMap();
        MuplarServices.install();
        ArtApkMain.prepareMainLooper();
        ArtApkMain.installActivityThreadForFramework(pkg, process);
        ClassLoader loader = ArtApkMain.createApkClassLoader(apk, pkg);
        Thread.currentThread().setContextClassLoader(loader);
        MuplarContext context = new MuplarContext(pkg, apk, loader);
        PackageInfo archive = context.getPackageManager().getPackageArchiveInfo(apk, 0);
        if (archive == null || !pkg.equals(archive.packageName)) throw new SecurityException("Worker APK identity mismatch");
        Application application = (Application) ArtApkMain.createWorkerApplication(pkg, context, loader);
        ArtApkMain.attachApplicationToActivityThread(application);
        IBinder root = new Controller(context, process);
        long server = MuplarBinderRpc.startServer(socket, root);
        System.out.println("[Muplar/Worker] ready package=" + pkg + " process=" + process + " socket=" + socket);
        // A fatal main-loop failure must reach main's process exit immediately:
        // stopServer can wait for RPC calls that are themselves awaiting this queue.
        Looper.loop();
        MuplarBinderRpc.stopServer(server);
    }

    private static final class Binding implements ServiceConnection {
        final CountDownLatch ready = new CountDownLatch(1);
        final IBinder life;
        final IBinder.DeathRecipient death;
        IBinder binder;
        Throwable failure;
        boolean registered;
        Binding(IBinder life, IBinder.DeathRecipient death) { this.life = life; this.death = death; }
        @Override public void onServiceConnected(ComponentName name, IBinder value) { binder = value; ready.countDown(); }
        @Override public void onNullBinding(ComponentName name) { ready.countDown(); }
        @Override public void onServiceDisconnected(ComponentName name) {
            failure = new IllegalStateException("Worker service disconnected before binding");
            ready.countDown();
        }
    }

    private static final class Controller extends Binder {
        final MuplarContext context;
        final String process;
        final Handler main = new Handler(Looper.getMainLooper());
        final Map<String, Binding> bindings = new HashMap<>(); // main looper only
        Controller(MuplarContext context, String process) {
            this.context = context; this.process = process;
            attachInterface(null, DESCRIPTOR);
        }

        @Override protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) throws RemoteException {
            if (code == INTERFACE_TRANSACTION) { reply.writeString(DESCRIPTOR); return true; }
            if (code != BIND && code != UNBIND) return false;
            data.enforceInterface(DESCRIPTOR);
            final String id = data.readString();
            if (id == null || id.isEmpty()) throw new IllegalArgumentException("Binding identity required");
            if (code == BIND) {
                final Intent intent = Intent.CREATOR.createFromParcel(data);
                final IBinder life = data.readStrongBinder();
                if (life == null || intent.getComponent() == null) throw new IllegalArgumentException("Explicit service/lifetime required");
                ServiceInfo info;
                try { info = context.getPackageManager().getServiceInfo(intent.getComponent(), 0); }
                catch (PackageManager.NameNotFoundException e) { throw new IllegalArgumentException("Unknown worker service", e); }
                if (!context.getPackageName().equals(info.packageName) || !process.equals(info.processName) ||
                        (info.flags & ServiceInfo.FLAG_ISOLATED_PROCESS) != 0) {
                    throw new SecurityException("Service does not belong to this worker process");
                }
                final Binding binding = new Binding(life, () -> main.post(() -> release(id)));
                if (!main.post(() -> {
                    try {
                        if (bindings.containsKey(id)) throw new IllegalArgumentException("Duplicate binding identity");
                        bindings.put(id, binding);
                        life.linkToDeath(binding.death, 0);
                        binding.registered = MuplarServiceRuntime.bind(context, intent, binding, Context.BIND_AUTO_CREATE,
                            context.getMainExecutor());
                        if (!binding.registered) throw new IllegalStateException("Worker service bind rejected");
                    } catch (Throwable error) {
                        binding.failure = error;
                        if (bindings.get(id) == binding) release(id);
                        binding.ready.countDown();
                    }
                })) throw new IllegalStateException("Worker main queue stopped");
                try { await(binding.ready); }
                catch (RuntimeException error) { main.post(() -> release(id)); throw error; }
                if (binding.failure != null) throw new IllegalStateException("Worker binding failed", binding.failure);
                reply.writeNoException();
                reply.writeStrongBinder(binding.binder);
            } else {
                CountDownLatch done = new CountDownLatch(1);
                final Throwable[] failure = {null};
                if (!main.post(() -> {
                    try { release(id); }
                    catch (Throwable error) { failure[0] = error; }
                    finally {
                        if (!main.post(done::countDown)) {
                            failure[0] = new IllegalStateException("Worker main queue stopped during teardown");
                            done.countDown();
                        }
                    }
                })) {
                    throw new IllegalStateException("Worker main queue stopped");
                }
                await(done);
                if (failure[0] != null) throw new IllegalStateException("Worker unbinding failed", failure[0]);
                reply.writeNoException();
            }
            return true;
        }

        void release(String id) {
            Binding binding = bindings.remove(id);
            if (binding == null) return;
            if (binding.ready.getCount() != 0 && binding.failure == null) {
                binding.failure = new IllegalStateException("Worker binding cancelled before callback");
            }
            try {
                try { binding.life.unlinkToDeath(binding.death, 0); } catch (RuntimeException ignored) {}
                if (binding.registered) { binding.registered = false; context.unbindService(binding); }
            } finally { binding.ready.countDown(); }
        }

        static void await(CountDownLatch latch) {
            try {
                if (!latch.await(45, TimeUnit.SECONDS)) throw new IllegalStateException("Worker service lifecycle timed out");
            } catch (InterruptedException error) { Thread.currentThread().interrupt(); throw new IllegalStateException(error); }
        }
    }
}
