package com.muplar.runtime;

import android.app.Application;
import android.app.Service;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.pm.ServiceInfo;
import android.os.Binder;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executor;

/** Auto-created, same-package services in the current ART process. */
final class MuplarServiceRuntime {
    private static final Object lock = new Object();
    private static final Map<ComponentName, Record> records = new HashMap<>();
    private static final List<Connection> connections = new ArrayList<>();

    private static final class Record {
        final ComponentName name;
        final MuplarContext owner;
        final ServiceInfo info;
        final Map<Intent.FilterComparison, Group> groups = new HashMap<>();
        volatile Service instance;
        Record(ComponentName name, MuplarContext owner, ServiceInfo info) {
            this.name = name; this.owner = owner; this.info = info;
        }
    }
    private static final class Group {
        final Intent intent;
        boolean bound;
        boolean active;
        boolean rebind;
        IBinder binder;
        Group(Intent intent) { this.intent = new Intent(intent); }
    }
    private static final class Connection {
        final MuplarContext context;
        final ServiceConnection callback;
        final Executor executor;
        final Record record;
        final Group group;
        volatile boolean cancelled;
        Connection(MuplarContext context, ServiceConnection callback, Executor executor,
                   Record record, Group group) {
            this.context = context; this.callback = callback; this.executor = executor;
            this.record = record; this.group = group;
        }
    }

    static boolean bind(MuplarContext context, Intent service, ServiceConnection callback,
                        int flags, Executor executor) {
        if (service == null || callback == null || executor == null) throw new NullPointerException();
        Intent request = new Intent(service);
        if (request.getComponent() == null && request.getPackage() == null) {
            throw new IllegalArgumentException("Service intent must specify a package or component");
        }
        ResolveInfo resolved = context.getPackageManager().resolveService(request, PackageManager.GET_META_DATA);
        if (resolved == null) return rejected(request, null, "not-found");
        ServiceInfo info = resolved.serviceInfo;
        ComponentName name = new ComponentName(info.packageName, info.name);
        boolean foreign = !context.getPackageName().equals(info.packageName);
        boolean otherProcess = info.processName != null &&
            !info.processName.equals(context.getApplicationInfo().processName);
        if ((info.flags & ServiceInfo.FLAG_ISOLATED_PROCESS) != 0) {
            return rejected(request, name, "isolated-process-identity-unavailable");
        }
        if (foreign && (!info.exported || (info.permission != null && !info.permission.isEmpty()))) {
            return rejected(request, name, "cross-package-permission-unsupported");
        }
        if (foreign || otherProcess) {
            if (!MuplarRemoteServices.available()) return rejected(request, name,
                foreign ? "cross-package-worker-unavailable" : "remote-process-worker-unavailable");
            if (flags != Context.BIND_AUTO_CREATE) return rejected(request, name, "unsupported-bind-flags-" + flags);
            return MuplarRemoteServices.bind(context, request, info, callback, executor);
        }
        if (flags != Context.BIND_AUTO_CREATE) return rejected(request, name, "unsupported-bind-flags-" + flags);
        if (!(context.getApplicationContext() instanceof Application)) {
            return rejected(request, name, "application-unavailable");
        }
        Handler handler = mainHandler();
        final Connection connection;
        synchronized (lock) {
            Record record = records.get(name);
            if (record == null) { record = new Record(name, context, info); records.put(name, record); }
            Intent.FilterComparison key = new Intent.FilterComparison(request);
            Group group = record.groups.get(key);
            if (group == null) { group = new Group(request); record.groups.put(key, group); }
            for (Connection existing : connections) {
                if (!existing.cancelled && existing.context == context && existing.callback == callback &&
                        existing.record == record && existing.group == group) return true;
            }
            connection = new Connection(context, callback, executor, record, group);
            connections.add(connection);
        }
        if (!handler.post(new Runnable() {
            @Override public void run() { activate(connection); }
        })) {
            synchronized (lock) {
                connection.cancelled = true;
                connections.remove(connection);
                if (!hasClients(connection.record, null) && connection.record.instance == null &&
                        records.get(connection.record.name) == connection.record) records.remove(connection.record.name);
            }
            return false;
        }
        System.out.println("[Muplar/Service] bind accepted component=" + name.flattenToShortString());
        return true;
    }

    static void unbind(MuplarContext context, ServiceConnection callback) {
        if (callback == null) throw new NullPointerException("connection");
        final List<Record> changed = new ArrayList<>();
        synchronized (lock) {
            for (int i = connections.size() - 1; i >= 0; --i) {
                Connection connection = connections.get(i);
                if (connection.context == context && connection.callback == callback) {
                    connection.cancelled = true;
                    connections.remove(i);
                    if (!changed.contains(connection.record)) changed.add(connection.record);
                }
            }
        }
        boolean remote = MuplarRemoteServices.unbind(context, callback);
        if (changed.isEmpty()) {
            if (remote) return;
            throw new IllegalArgumentException("Service connection is not registered");
        }
        if (!mainHandler().post(new Runnable() {
            @Override public void run() { for (Record record : changed) release(record); }
        })) {
            // A quitting main queue cannot deliver component lifecycle calls.
            // Drop registry ownership and make that failure explicit to the caller.
            for (Record record : changed) forget(record);
            throw new IllegalStateException("Main looper rejected service teardown");
        }
    }

    private static Handler mainHandler() {
        Looper looper = Looper.getMainLooper();
        if (looper == null) throw new IllegalStateException("Service lifecycle requires the main looper");
        return new Handler(looper);
    }

    private static void activate(final Connection connection) {
        if (connection.cancelled) { release(connection.record); return; }
        Record record = connection.record;
        try {
            if (record.instance == null) record.instance = create(record);
            if (connection.cancelled) { release(record); return; }
            Group group = connection.group;
            if (!group.bound) {
                group.binder = record.instance.onBind(new Intent(group.intent));
                group.bound = true;
                group.active = true;
            } else if (!group.active) {
                group.active = true;
                if (group.rebind) {
                    group.rebind = false;
                    record.instance.onRebind(new Intent(group.intent));
                }
            }
            connection.executor.execute(new Runnable() {
                @Override public void run() {
                    if (connection.cancelled) return;
                    if (connection.group.binder == null) connection.callback.onNullBinding(connection.record.name);
                    else connection.callback.onServiceConnected(connection.record.name, connection.group.binder);
                }
            });
        } catch (Throwable error) {
            forget(record);
            if (error instanceof Error) throw (Error) error;
            throw new IllegalStateException("Service lifecycle failed for " + record.name, error);
        }
    }

    private static void forget(Record record) {
        synchronized (lock) {
            for (int i = connections.size() - 1; i >= 0; --i) {
                if (connections.get(i).record == record) {
                    connections.get(i).cancelled = true;
                    connections.remove(i);
                }
            }
            if (records.get(record.name) == record) records.remove(record.name);
        }
    }

    private static Service create(Record record) throws Exception {
        Application application = (Application) record.owner.getApplicationContext();
        MuplarContext context = new MuplarContext(record.info.packageName,
            record.info.applicationInfo.sourceDir, record.owner.getClassLoader());
        context.setApplicationContext(application);
        Class<?> type = Class.forName(record.info.name, true, context.getClassLoader());
        Service instance = type.asSubclass(Service.class).getDeclaredConstructor().newInstance();
        Class<?> threadClass = Class.forName("android.app.ActivityThread");
        Object thread = threadClass.getMethod("currentActivityThread").invoke(null);
        Object manager = MuplarServices.getBinder("activity").queryLocalInterface("android.app.IActivityManager");
        Method attach = Service.class.getMethod("attach", Context.class, threadClass, String.class,
            IBinder.class, Application.class, Object.class);
        attach.invoke(instance, context, thread, record.info.name, new Binder(), application, manager);
        instance.onCreate();
        System.out.println("[Muplar/Service] created component=" + record.name.flattenToShortString());
        return instance;
    }

    private static boolean hasClients(Record record, Group group) {
        synchronized (lock) {
            for (Connection connection : connections) {
                if (!connection.cancelled && connection.record == record &&
                        (group == null || connection.group == group)) return true;
            }
        }
        return false;
    }

    private static void release(Record record) {
        // All lifecycle calls execute on the main looper, outside the registry lock.
        if (record.instance != null) {
            List<Group> groups;
            synchronized (lock) { groups = new ArrayList<>(record.groups.values()); }
            for (Group group : groups) {
                if (group.active && !hasClients(record, group)) {
                    group.active = false;
                    group.rebind = record.instance.onUnbind(new Intent(group.intent));
                }
            }
        }
        synchronized (lock) {
            if (hasClients(record, null)) return;
            if (records.get(record.name) == record) records.remove(record.name);
        }
        if (record.instance != null) {
            record.instance.onDestroy();
            record.instance = null;
            System.out.println("[Muplar/Service] destroyed component=" + record.name.flattenToShortString());
        }
    }

    private static boolean rejected(Intent request, ComponentName component, String reason) {
        System.err.println("[Muplar/Service] bind rejected action=" + request.getAction() +
            " package=" + request.getPackage() + " component=" +
            (component != null ? component.flattenToShortString() : request.getComponent()) + " reason=" + reason);
        return false;
    }
}
