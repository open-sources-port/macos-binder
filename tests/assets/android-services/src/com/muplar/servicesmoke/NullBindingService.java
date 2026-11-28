package com.muplar.servicesmoke;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;
import android.os.Looper;

public final class NullBindingService extends Service {
    static int created, bound, unbound, destroyed;
    @Override public void onCreate() {
        super.onCreate();
        MainActivity.require(Looper.myLooper() == Looper.getMainLooper(), "null service onCreate off main");
        created++;
    }
    @Override public IBinder onBind(Intent intent) { bound++; return null; }
    @Override public boolean onUnbind(Intent intent) { unbound++; return false; }
    @Override public void onDestroy() { destroyed++; super.onDestroy(); }
}
