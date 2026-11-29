package com.muplar.serviceworkersmoke;

import android.app.Application;
import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;
import android.os.RemoteException;

public final class WorkerService extends Service {
    private final String instance = Long.toHexString(System.nanoTime()) + "-"
        + Integer.toHexString(System.identityHashCode(this));
    private final Binder binder = new Binder() {
        { attachInterface(null, SharedState.DESCRIPTOR); }
        @Override protected boolean onTransact(int code, Parcel data, Parcel reply, int flags)
                throws RemoteException {
            if (code == IBinder.INTERFACE_TRANSACTION) { reply.writeString(SharedState.DESCRIPTOR); return true; }
            if (code != SharedState.QUERY && code != SharedState.CALLBACK) return false;
            data.enforceInterface(SharedState.DESCRIPTOR);
            if (code == SharedState.QUERY) {
                int input = data.readInt();
                reply.writeNoException();
                reply.writeInt(input * 2);
                reply.writeString(getPackageName());
                reply.writeString(Application.getProcessName());
                reply.writeInt(android.os.Process.myPid());
                reply.writeInt(SharedState.value);
                reply.writeInt(SharedState.applicationCreates);
                reply.writeInt(SharedState.serviceCreates);
                reply.writeInt(SharedState.serviceBinds);
                reply.writeInt(SharedState.serviceUnbinds);
                reply.writeString(instance);
                return true;
            }
            IBinder callback = data.readStrongBinder();
            SharedState.require(callback != null, "client callback absent");
            Parcel call = Parcel.obtain(callback), result = Parcel.obtain();
            try {
                call.writeInterfaceToken(SharedState.CALLBACK_DESCRIPTOR);
                call.writeInt(21);
                SharedState.require(callback.transact(SharedState.QUERY, call, result, 0), "client callback transaction failed");
                result.readException();
                int answer = result.readInt();
                String process = result.readString();
                int state = result.readInt();
                SharedState.require(answer == 42 && SharedState.PACKAGE.equals(process)
                    && state == 91, "callback executed outside the client process");
                reply.writeNoException();
                reply.writeInt(answer);
                return true;
            } finally { call.recycle(); result.recycle(); }
        }
    };

    @Override public void onCreate() {
        super.onCreate();
        SharedState.require(Looper.myLooper() == Looper.getMainLooper(), "worker onCreate off main looper");
        SharedState.require(SharedState.PACKAGE.equals(getPackageName()), "worker package context incorrect");
        SharedState.require((SharedState.PACKAGE + ":worker").equals(Application.getProcessName()), "declared worker process name missing");
        SharedState.require(SharedState.value == 23 && SharedState.applicationCreates == 1,
            "worker Application initialization missing or repeated");
        SharedState.serviceCreates++;
        System.out.println("SERVICE_WORKER_TEST_CREATE instance=" + instance
            + " process=" + Application.getProcessName() + " pid=" + android.os.Process.myPid());
    }
    @Override public IBinder onBind(Intent intent) {
        SharedState.require(Looper.myLooper() == Looper.getMainLooper(), "worker onBind off main looper");
        SharedState.serviceBinds++;
        System.out.println("SERVICE_WORKER_TEST_BIND instance=" + instance + " count=" + SharedState.serviceBinds);
        return binder;
    }
    @Override public boolean onUnbind(Intent intent) {
        SharedState.require(Looper.myLooper() == Looper.getMainLooper(), "worker onUnbind off main looper");
        SharedState.serviceUnbinds++;
        System.out.println("SERVICE_WORKER_TEST_UNBIND instance=" + instance + " count=" + SharedState.serviceUnbinds);
        return false;
    }
    @Override public void onDestroy() {
        SharedState.require(Looper.myLooper() == Looper.getMainLooper(), "worker onDestroy off main looper");
        System.out.println("SERVICE_WORKER_TEST_DESTROY instance=" + instance);
        super.onDestroy();
    }
}
