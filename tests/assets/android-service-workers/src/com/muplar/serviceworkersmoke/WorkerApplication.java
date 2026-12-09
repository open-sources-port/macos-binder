package com.muplar.serviceworkersmoke;

import android.app.Application;

public final class WorkerApplication extends Application {
    @Override public void onCreate() {
        super.onCreate();
        SharedState.applicationCreates++;
        String process = Application.getProcessName();
        long online = android.system.Os.sysconf(android.system.OsConstants._SC_NPROCESSORS_ONLN);
        long configured = android.system.Os.sysconf(android.system.OsConstants._SC_NPROCESSORS_CONF);
        long pagesize = android.system.Os.sysconf(android.system.OsConstants._SC_PAGESIZE);
        int available = Runtime.getRuntime().availableProcessors();
        SharedState.require(available > 0 && available == online && online == configured,
            "Java/native processor budgets disagree");
        SharedState.require(pagesize >= 4096 && (pagesize & (pagesize - 1)) == 0,
            "unrelated sysconf page size query changed");
        System.out.println("SERVICE_WORKER_CPU_BUDGET available=" + available + " pagesize=" + pagesize);
        if ((SharedState.PACKAGE + ":brokenworker").equals(process)) {
            System.out.println("SERVICE_BROKEN_WORKER_APP_THROW");
            throw new IllegalStateException("deliberate worker Application startup failure");
        }
        if (process != null && process.startsWith(SharedState.PACKAGE + ":")) {
            SharedState.require(SharedState.value == 7, "worker inherited client static state");
            SharedState.value = 23;
        }
        System.out.println("SERVICE_WORKER_APP_CREATE process=" + process
            + " pid=" + android.os.Process.myPid() + " creates=" + SharedState.applicationCreates);
    }
}
