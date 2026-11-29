package com.muplar.serviceworkersmoke;

import android.app.Application;
import android.app.Service;
import android.content.Intent;
import android.os.IBinder;
import android.os.Looper;

public final class NullWorkerService extends Service {
    @Override public void onCreate() {
        super.onCreate();
        SharedState.require(Looper.myLooper() == Looper.getMainLooper(), "null worker onCreate off main");
        SharedState.require((SharedState.PACKAGE + ":nullworker").equals(Application.getProcessName()), "null worker process name wrong");
        SharedState.require(SharedState.value == 23 && SharedState.applicationCreates == 1, "null worker Application initialization missing");
        System.out.println("SERVICE_NULL_WORKER_TEST_CREATE");
    }
    @Override public IBinder onBind(Intent intent) {
        System.out.println("SERVICE_NULL_WORKER_TEST_BIND");
        return null;
    }
    @Override public boolean onUnbind(Intent intent) {
        System.out.println("SERVICE_NULL_WORKER_TEST_UNBIND");
        return false;
    }
    @Override public void onDestroy() {
        System.out.println("SERVICE_NULL_WORKER_TEST_DESTROY");
        super.onDestroy();
    }
}
