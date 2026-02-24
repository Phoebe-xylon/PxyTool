package com.XposeHook;
import android.os.Build;
import android.util.Log;

import com.XposeHook.Config.Config;
import com.XposeHook.Module.DexDumpHook;
import com.XposeHook.Module.Gadget;
import com.XposeHook.Module.HightDexDumpHook;
import com.XposeHook.Module.Qunar;
import com.XposeHook.Module.Sohu;
import com.XposeHook.Module.Tongcheng;
import com.XposeHook.Module.Vzcom;
import com.XposeHook.Module.Xmnair;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.HashSet;
import java.util.Set;

import javax.net.ssl.KeyManager;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;
import de.robv.android.xposed.XposedBridge;

public class XposedModule implements IXposedHookLoadPackage  {
    private static final Set<String> hookedPackages = new HashSet<>();

    @Override
    public void handleLoadPackage(final XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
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

//        XposedHelpers.findAndHookMethod(
//                "javax.net.ssl.SSLContext",
//                lpparam.classLoader,
//                "init",
//                KeyManager[].class,
//                TrustManager[].class,
//                SecureRandom.class,
//                new XC_MethodHook() {
//                    @Override
//                    protected void beforeHookedMethod(MethodHookParam param) {
//                        TrustManager[] trustManagers = new TrustManager[]{
//                                new X509TrustManager() {
//                                    @Override
//                                    public void checkClientTrusted(X509Certificate[] chain, String authType) {
//                                    }
//
//                                    @Override
//                                    public void checkServerTrusted(X509Certificate[] chain, String authType) {
//                                    }
//
//                                    @Override
//                                    public X509Certificate[] getAcceptedIssuers() {
//                                        return new X509Certificate[0];
//                                    }
//                                }
//                        };
//                        XposedBridge.log("【XposedHook】Intercepted trustmanager request");
//                        param.args[1] = trustManagers;
//                    }
//
//                }
//        );
        String targetPackage = readTargetPackage();
//        String targetPackage =  Config.TARGET_PACKAGE;
        String currentProcessName = lpparam.processName;
        String packageName = lpparam.packageName;
        Log.i("targetPackage",targetPackage+currentProcessName+currentProcessName);
//        if (targetPackage != null && targetPackage.equals(lpparam.packageName)) {
        if (targetPackage != null && targetPackage.equals(packageName)&&packageName.equals(currentProcessName)) {

            // ✅ 防止重复 hook 同一个包（关键！）
            synchronized (hookedPackages) {
                if (hookedPackages.contains(lpparam.packageName)) {
                    return;
                }
                hookedPackages.add(lpparam.packageName);
            }
            Gadget.getInstance().hookMethods(lpparam);
//            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) { // Android 8.0 = API 26
//                Log.i("targetPackage", "Using HighDexDumpHook for Android 8+");
//                HightDexDumpHook.getInstance().hookMethods(lpparam);
//
//            } else {
//                Log.i("targetPackage", "Using DexDumpHook for Android <8.0");
//                DexDumpHook.getInstance().hookMethods(lpparam);
//            }
        }
        switch (lpparam.packageName){
            case "com.MobileTicket":
//                MobileTicket.getInstance().hookMethods(lpparam);
                break;
            case "com.ecommerce.xmnair":
                Xmnair.getInstance().hookMethods(lpparam);
                break;
            case "veryzhun.vzcom":
                Vzcom.getInstance().hookMethods(lpparam);
                break;
            case "com.Qunar":
                Qunar.getInstance().hookMethods(lpparam);
                break;
            case "com.tongcheng.android":
                Tongcheng.getInstance().hookMethods(lpparam);
                break;
            case "com.sohu.sohuhy":
//                Sohu.getInstance().hookMethods(lpparam);
                break;
            default:
                break;

        }
    }

    private String readTargetPackage() {
        String path = "/data/local/tmp/xposed_target.txt";
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                byte[] bytes = Files.readAllBytes(Paths.get(path));
                return new String(bytes, StandardCharsets.UTF_8).trim();
            } else {
                // 兼容 Android O 以下版本
                File file = new File(path);
                StringBuilder content = new StringBuilder();
                BufferedReader reader = new BufferedReader(new FileReader(file));
                String line;
                while ((line = reader.readLine()) != null) {
                    content.append(line).append('\n');
                }
                reader.close();
                return content.toString().trim();
            }
        } catch (IOException e) {
            Log.e("XposedHook", "Read target error: " + e.getMessage(), e);
            return null;
        }
    }
}