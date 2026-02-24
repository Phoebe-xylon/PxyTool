package com.XposeHook.Module;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class StackTrace implements HookModuleIface  {

    public static HookModuleIface getInstance() {
        return new StackTrace();
    }

    private static final String TAG = "StackTraceJavaHook";

    @Override
    public void hookMethods(XC_LoadPackage.LoadPackageParam lpparam) {
        // Hook Thread.getStackTrace()：返回一个“干净”的假调用栈
        XposedHelpers.findAndHookMethod("java.lang.Thread", lpparam.classLoader, "getStackTrace", new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                // 构造一个看似正常的调用栈（模拟正常业务方法）
                StackTraceElement[] fakeStack = {
                        new StackTraceElement("android.app.ActivityThread", "main", "ActivityThread.java", 1234),
                        new StackTraceElement("java.lang.reflect.Method", "invoke", "Method.java", 567)
                };
                param.setResult(fakeStack);
                // ⚠️ 不要打印任何包含 "xposed"/"hook"/"frida" 的日志！
            }
        });


        // Hook Log.getStackTraceString(Throwable)：过滤敏感内容
        XposedHelpers.findAndHookMethod("android.util.Log", lpparam.classLoader, "getStackTraceString", Throwable.class, new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                String originalLog = (String) param.getResult();
                if (originalLog == null) return;

                // 清除常见 hook 框架痕迹（不只 xposed）
                String cleanedLog = originalLog
                        .replaceAll("(?i)xposed", "")          // 大小写不敏感
                        .replaceAll("(?i)frida", "")
                        .replaceAll("(?i)substrate", "")
                        .replaceAll("(?i)zygisk", "")
                        .replaceAll("(?i)magisk", "")
                        .replaceAll("de\\.robv\\.android\\.xposed", "")
                        .replaceAll("com.saurik.substrate", "")
                        .replaceAll("libriru", "")
                        .replaceAll("libepic", "");

                // 如果清理后为空或只剩空白，返回一个无害的占位符（避免 null 或空字符串引起怀疑）
                if (cleanedLog.trim().isEmpty()) {
                    cleanedLog = "at java.lang.Object.wait(Native Method)";
                }

                param.setResult(cleanedLog);
            }
        });

    }
}
