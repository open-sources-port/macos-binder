package com.muplar.servicesmoke;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;

public final class DisabledService extends Service {
    static int created;
    @Override public void onCreate() { super.onCreate(); created++; }
    @Override public IBinder onBind(Intent intent) { throw new AssertionError("disabled service was instantiated"); }
}
