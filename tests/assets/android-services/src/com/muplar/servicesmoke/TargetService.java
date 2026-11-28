package com.muplar.servicesmoke;

import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;
import android.os.RemoteException;

public final class TargetService extends Service {
    static final String DESCRIPTOR = "com.muplar.servicesmoke.IAnswer";
    static final int TRANSACTION_ANSWER = IBinder.FIRST_CALL_TRANSACTION + 1;
    static int created, bound, unbound, rebound, destroyed;
    static boolean requestRebind;
    static String lastReboundAction;

    static void reset() {
        created = bound = unbound = rebound = destroyed = 0;
        requestRebind = false;
        lastReboundAction = null;
    }

    private final Binder binder = new Binder() {
        { attachInterface(null, DESCRIPTOR); }
        @Override protected boolean onTransact(int code, Parcel data, Parcel reply, int flags)
                throws RemoteException {
            if (code != TRANSACTION_ANSWER) return super.onTransact(code, data, reply, flags);
            data.enforceInterface(DESCRIPTOR);
            int value = data.readInt();
            reply.writeNoException();
            reply.writeInt(value * 2);
            return true;
        }
    };

    @Override public void onCreate() {
        super.onCreate();
        MainActivity.require(Looper.myLooper() == Looper.getMainLooper(), "service onCreate off main looper");
        MainActivity.require("com.muplar.servicesmoke".equals(getPackageName()), "service context missing");
        MainActivity.require(getResources() != null && getClassLoader() != null, "service resources/classloader missing");
        created++;
    }
    @Override public IBinder onBind(Intent intent) {
        MainActivity.require(Looper.myLooper() == Looper.getMainLooper(), "service onBind off main looper");
        bound++;
        return binder;
    }
    @Override public boolean onUnbind(Intent intent) {
        MainActivity.require(Looper.myLooper() == Looper.getMainLooper(), "service onUnbind off main looper");
        unbound++;
        return requestRebind;
    }
    @Override public void onRebind(Intent intent) {
        MainActivity.require(Looper.myLooper() == Looper.getMainLooper(), "service onRebind off main looper");
        rebound++;
        lastReboundAction = intent.getAction();
    }
    @Override public void onDestroy() {
        MainActivity.require(Looper.myLooper() == Looper.getMainLooper(), "service onDestroy off main looper");
        destroyed++;
        super.onDestroy();
    }
}
