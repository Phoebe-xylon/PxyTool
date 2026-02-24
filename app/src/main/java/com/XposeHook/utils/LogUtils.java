package com.XposeHook.utils;

import android.util.Log;

public class LogUtils {
    private static final int MAX_LOG_LENGTH = 3000; // 留点余量

    public static void d(String tag, String msg) {
        logInternal(Log.DEBUG, tag, msg);
    }

    public static void i(String tag, String msg) {
        logInternal(Log.INFO, tag, msg);
    }

    public static void e(String tag, String msg) {
        logInternal(Log.ERROR, tag, msg);
    }

    public static void e(String tag, String msg, Throwable tr) {
        logInternal(Log.ERROR, tag, msg + "\n" + Log.getStackTraceString(tr));
    }

    private static void logInternal(int priority, String tag, String msg) {
        if (msg == null) {
            msg = "null";
        }
        if (msg.length() <= MAX_LOG_LENGTH) {
            Log.println(priority, tag, msg);
            return;
        }

        // 分段打印
        int start = 0;
        while (start < msg.length()) {
            int end = Math.min(start + MAX_LOG_LENGTH, msg.length());
            Log.println(priority, tag, msg.substring(start, end));
            start = end;
        }
    }
}