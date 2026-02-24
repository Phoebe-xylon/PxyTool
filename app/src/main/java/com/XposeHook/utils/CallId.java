package com.XposeHook.utils;

import java.util.UUID;

public class CallId {
    private static final ThreadLocal<String> callId = new ThreadLocal<>();

    public static void set(String id) {
        callId.set(id);
    }

    public static String get() {
        return callId.get();
    }

    public static void clear() {
        callId.remove();
    }

    public static String generateId() {
        return UUID.randomUUID().toString();
    }
}