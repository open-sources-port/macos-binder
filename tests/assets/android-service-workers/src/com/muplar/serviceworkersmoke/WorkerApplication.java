package com.muplar.serviceworkersmoke;

import android.app.Application;

public final class WorkerApplication extends Application {
    @Override public void onCreate() {
        super.onCreate();
        SharedState.applicationCreates++;
        String process = Application.getProcessName();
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
