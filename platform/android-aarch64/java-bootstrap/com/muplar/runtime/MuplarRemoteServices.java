package com.muplar.runtime;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.ServiceInfo;
import android.os.Binder;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;
import android.os.RemoteException;
import java.lang.ref.WeakReference;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/** Explicit, opt-in service workers; each connection owns a daemon lease. */
final class MuplarRemoteServices {
    static final int STATUS = 34, ACQUIRE = 35, RELEASE = 36;
    private static final ExecutorService io = Executors.newFixedThreadPool(2, runnable ->
        new Thread(runnable, "MuplarServiceWorkerIO"));
    private static final AtomicLong nextId = new AtomicLong();
    private static final List<Connection> connections = new ArrayList<>();
    private static final Map<String, Boolean> capabilities = new HashMap<>();
    private static final class WorkerEndpoint {
        volatile WeakReference<IBinder> root = new WeakReference<>(null);
        int users; // guarded by workerRoots
    }
    private static final Map<String, WorkerEndpoint> workerRoots = new HashMap<>();

    private static IBinder connectWorker(String endpoint) throws RemoteException {
        final WorkerEndpoint worker;
        synchronized (workerRoots) {
            workerRoots.entrySet().removeIf(entry -> {
                WorkerEndpoint candidate = entry.getValue();
                IBinder binder = candidate.root.get();
                return candidate.users == 0 && (binder == null || !binder.isBinderAlive());
            });
            worker = workerRoots.computeIfAbsent(endpoint, key -> new WorkerEndpoint());
            ++worker.users;
        }
        try {
            // Serialize connection setup only for this worker. A slow endpoint
            // must not block bindings to another application's process.
            synchronized (worker) {
                IBinder root = worker.root.get();
                if (root == null || !root.isBinderAlive()) {
                    root = MuplarBinderRpc.connect(endpoint);
                    worker.root = new WeakReference<>(root);
                    System.out.println("[Muplar/Service] worker transport connected endpoint=" + endpoint);
                }
                return root;
            }
        } finally {
            synchronized (workerRoots) {
                --worker.users;
                if (worker.users == 0 && worker.root.get() == null)
                    workerRoots.remove(endpoint, worker);
            }
        }
    }

    static boolean available() {
        String socket = FrameworkServiceClient.getServiceSocket();
        synchronized (capabilities) {
            Boolean stored = capabilities.get(socket);
            if (stored != null) return stored;
        }
        boolean enabled = "enabled".equals(MuplarSocketClient.request(socket, STATUS, ""));
        synchronized (capabilities) { capabilities.put(socket, enabled); }
        return enabled;
    }

    static boolean bind(MuplarContext context, Intent intent, ServiceInfo info,
                        ServiceConnection callback, Executor executor) {
        final Connection connection;
        Intent request = new Intent(intent).setComponent(new ComponentName(info.packageName, info.name));
        synchronized (connections) {
            for (Connection existing : connections) {
                if (!existing.cancelled && existing.context == context && existing.callback == callback &&
                        existing.request.filterEquals(request)) return true;
            }
            connection = new Connection(context, request, info, callback, executor);
            connections.add(connection);
        }
        if (!new Handler(Looper.getMainLooper()).post(() -> {
            if (!connection.cancelled) io.execute(connection::open);
        })) {
            synchronized (connections) { connections.remove(connection); connection.cancelled = true; }
            return false;
        }
        return true;
    }

    static boolean unbind(MuplarContext context, ServiceConnection callback) {
        List<Connection> removed = new ArrayList<>();
        synchronized (connections) {
            for (int i = connections.size() - 1; i >= 0; --i) {
                Connection connection = connections.get(i);
                if (connection.context == context && connection.callback == callback) {
                    connection.cancelled = true;
                    connections.remove(i);
                    removed.add(connection);
                }
            }
        }
        for (Connection connection : removed) io.execute(connection::close);
        return !removed.isEmpty();
    }

    private static final class Connection {
        final MuplarContext context;
        final Intent request;
        final ServiceInfo info;
        final ServiceConnection callback;
        final Executor executor;
        final ComponentName name;
        final String id = Long.toString(System.nanoTime()) + "-" + nextId.incrementAndGet();
        final IBinder lifetime = new Binder();
        final AtomicBoolean lost = new AtomicBoolean();
        final Object callbackLock = new Object();
        volatile boolean cancelled;
        volatile boolean delivered;
        volatile IBinder root;
        MuplarSocketClient lease;
        String leaseId;
        final IBinder.DeathRecipient death = () -> failed("worker-died");

        Connection(MuplarContext context, Intent request, ServiceInfo info, ServiceConnection callback, Executor executor) {
            this.context = context; this.request = request; this.info = info;
            this.callback = callback; this.executor = executor;
            this.name = request.getComponent();
        }

        void open() {
            try {
                if (cancelled) return;
                MuplarSocketClient client = MuplarSocketClient.connect(FrameworkServiceClient.getServiceSocket());
                if (client == null) throw new IllegalStateException("Worker manager unavailable");
                String endpoint;
                synchronized (this) {
                    if (cancelled) { client.close(); return; }
                    lease = client;
                    String payload = info.packageName + "\n" + info.processName + "\n" + info.applicationInfo.sourceDir;
                    if (!lease.sendFrame(ACQUIRE, payload)) throw new IllegalStateException("Worker acquire send failed");
                    MuplarSocketClient.Frame reply = lease.readFrame();
                    if (reply == null || reply.opcode != (ACQUIRE | MuplarSocketClient.REPLY_FLAG)) {
                        throw new IllegalStateException("Worker acquire response missing");
                    }
                    String[] fields = reply.payload.split("\n", -1);
                    if (fields.length < 5 || !"ok".equals(fields[0])) {
                        throw new IllegalStateException("Worker acquire rejected: " + reply.payload.replace('\n', ' '));
                    }
                    leaseId = fields[1]; endpoint = fields[2];
                    System.out.println("[Muplar/Service] worker acquired component=" + name.flattenToShortString() +
                        " process=" + info.processName + " host_pid=" + fields[3] + " log=" + fields[4]);
                }
                long deadline = System.nanoTime() + 45_000_000_000L;
                while (!cancelled && System.nanoTime() < deadline) {
                    synchronized (this) {
                        if (lease == null) return;
                        if (!lease.sendFrame(STATUS, leaseId)) throw new IllegalStateException("Worker status send failed");
                        MuplarSocketClient.Frame status = lease.readFrame();
                        if (status == null || status.opcode != (STATUS | MuplarSocketClient.REPLY_FLAG) ||
                                !"alive".equals(status.payload)) throw new IllegalStateException("Worker exited before ready");
                    }
                    try { root = connectWorker(endpoint); break; }
                    catch (android.os.RemoteException notReady) { Thread.sleep(100); }
                }
                if (cancelled) { close(); return; }
                if (root == null) throw new IllegalStateException("Worker ready timeout");
                root.linkToDeath(death, 0);
                Parcel data = Parcel.obtain(root), reply = Parcel.obtain();
                final IBinder binder;
                try {
                    data.writeInterfaceToken(MuplarServiceWorkerMain.DESCRIPTOR);
                    data.writeString(id); request.writeToParcel(data, 0); data.writeStrongBinder(lifetime);
                    if (!root.transact(MuplarServiceWorkerMain.BIND, data, reply, 0)) {
                        throw new IllegalStateException("Worker controller rejected bind transaction");
                    }
                    reply.readException(); binder = reply.readStrongBinder();
                } finally { data.recycle(); reply.recycle(); }
                if (cancelled) { close(); return; }
                executor.execute(() -> {
                    synchronized (callbackLock) {
                        if (cancelled || lost.get()) return;
                        delivered = binder != null;
                        if (binder == null) callback.onNullBinding(name);
                        else callback.onServiceConnected(name, binder);
                    }
                });
            } catch (Throwable error) {
                try {
                    if (!cancelled) failed(error.getClass().getSimpleName() + ":" + error.getMessage());
                } finally { close(); }
            }
        }

        void failed(String reason) {
            if (cancelled || !lost.compareAndSet(false, true)) return;
            System.err.println("[Muplar/Service] worker failed component=" + name.flattenToShortString() + " reason=" + reason);
            closeLease();
            try {
                executor.execute(() -> {
                    synchronized (callbackLock) {
                        if (cancelled) return;
                        if (delivered) callback.onServiceDisconnected(name);
                        else callback.onBindingDied(name);
                    }
                });
            } catch (RuntimeException error) {
                System.err.println("[Muplar/Service] worker failure callback rejected component=" +
                    name.flattenToShortString() + " error=" + error);
            }
        }

        void close() {
            IBinder controller = root;
            if (controller != null) {
                try {
                    if (controller.isBinderAlive()) {
                        Parcel data = Parcel.obtain(controller), reply = Parcel.obtain();
                        try {
                            data.writeInterfaceToken(MuplarServiceWorkerMain.DESCRIPTOR); data.writeString(id);
                            if (controller.transact(MuplarServiceWorkerMain.UNBIND, data, reply, 0)) reply.readException();
                        } finally { data.recycle(); reply.recycle(); }
                    }
                    controller.unlinkToDeath(death, 0);
                } catch (Exception error) {
                    System.err.println("[Muplar/Service] worker cleanup component=" + name.flattenToShortString() + " error=" + error);
                }
            }
            root = null;
            closeLease();
        }

        synchronized void closeLease() {
            MuplarSocketClient client = lease;
            lease = null;
            if (client != null) {
                // Disconnect is the lease release fallback even after a worker crash.
                try {
                    if (leaseId != null && client.sendFrame(RELEASE, leaseId)) client.readFrame();
                } finally { client.close(); }
            }
        }
    }
}
