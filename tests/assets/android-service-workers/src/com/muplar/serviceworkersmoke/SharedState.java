package com.muplar.serviceworkersmoke;

final class SharedState {
    static final String PACKAGE = "com.muplar.serviceworkersmoke.server";
    static final String DESCRIPTOR = "com.muplar.serviceworkersmoke.IWorker";
    static final String CALLBACK_DESCRIPTOR = "com.muplar.serviceworkersmoke.IClient";
    static final int QUERY = android.os.IBinder.FIRST_CALL_TRANSACTION;
    static final int CALLBACK = QUERY + 1;
    static volatile int value = 7;
    static volatile int applicationCreates;
    static volatile int serviceCreates;
    static volatile int serviceBinds;
    static volatile int serviceUnbinds;
    private SharedState() {}
    static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
