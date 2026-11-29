package com.muplar.serviceworkersmoke;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;

/** Its onCreate failure must abort the worker and fail the pending bind promptly. */
public final class CrashWorkerService extends Service {
    @Override public void onCreate() {
        super.onCreate();
        System.out.println("SERVICE_CRASH_WORKER_TEST_CREATE_STARTED");
        throw new IllegalStateException("deliberate worker Service.onCreate failure");
    }
    @Override public IBinder onBind(Intent intent) {
        System.out.println("SERVICE_CRASH_WORKER_TEST_BIND");
        throw new AssertionError("service bound after onCreate failed");
    }
}
