package com.muplar.serviceworkersmoke;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;

/** Its Application throws before this component may be instantiated. */
public final class BrokenWorkerService extends Service {
    @Override public void onCreate() {
        System.out.println("SERVICE_BROKEN_WORKER_TEST_CREATE");
        throw new AssertionError("service created after worker Application failed");
    }
    @Override public IBinder onBind(Intent intent) {
        throw new AssertionError("service bound after worker Application failed");
    }
}
