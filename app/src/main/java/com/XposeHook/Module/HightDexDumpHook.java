package com.XposeHook.Module;

import static com.XposeHook.Module.NativeDumper.dumpAllLoadedDexFromArt;

import android.content.Context;
import android.os.Build;
import android.util.Log;

import java.io.BufferedReader;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.lang.reflect.Constructor;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class HightDexDumpHook implements HookModuleIface {
    private static final String TAG = "ActiveDexDumper";
    private static final AtomicBoolean hooksInstalled = new AtomicBoolean(false);
    private static final java.util.Map<String, Set<String>> dumpedPathsByPkg = new java.util.concurrent.ConcurrentHashMap<>();
    private static final AtomicBoolean isDumping = new AtomicBoolean(false);
    private static volatile boolean selinuxToggled = false;
    private static final AtomicBoolean memoryDumpTriggeredOnce = new AtomicBoolean(false);


    public static HookModuleIface getInstance() {
        return new HightDexDumpHook();
    }

    @Override
    public void hookMethods(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            XposedHelpers.findAndHookMethod("android.app.Application", lpparam.classLoader,
                    "attach", Context.class, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            if (hooksInstalled.compareAndSet(false, true)) {
//                                String fallbackDataDir = (lpparam.appInfo != null) ? lpparam.appInfo.dataDir : null;
//                                Log.i(TAG, "Delayed init hooks for " + lpparam.packageName);
                                triggerMemoryDump(lpparam.packageName, "app_oncreate");

                            }
                        }
                    });
        } catch (Exception e) {
            Log.e(TAG, "Failed to delay hook", e);
            if (hooksInstalled.compareAndSet(false, true)) {
                // fallback: 尝试从 lpparam 获取（可能为 null）
                if (lpparam.appInfo != null) {
                    installAllHooks(lpparam,lpparam.appInfo.dataDir);
                }

            }
        }
    }
    private String resolveDataDir(XC_LoadPackage.LoadPackageParam lpparam, String fallback) {
        if (lpparam.appInfo != null && lpparam.appInfo.dataDir != null) {
            return lpparam.appInfo.dataDir;
        }
        if (fallback != null) {
            return fallback;
        }
        // 最终兜底：构造标准路径（适用于绝大多数应用）
        return "/data/data/" + lpparam.packageName;
    }


    // region ==================== Application.onCreate (兜底) ====================
    private void hookApplicationOnCreate(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> appClass = Class.forName("android.app.Application");
            XposedHelpers.findAndHookMethod(appClass, "onCreate", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
//                    if (memoryDumpTriggeredOnce.compareAndSet(false, true)) {
//                        Log.i(TAG, "[兜底] Application.onCreate → trigger memory scan (FIRST TIME ONLY)");
                        triggerMemoryDump(lpparam.packageName, "app_oncreate");
//                    } else {
//                        Log.i(TAG, "[兜底] Application.onCreate → already triggered, skip.");
//                    }
                }
            });
        } catch (Throwable t) {
            Log.e(TAG, "Failed to hook Application.onCreate", t);
        }
    }
    // endregion



    private void installAllHooks(XC_LoadPackage.LoadPackageParam lpparam, String fallbackDataDir){
        String dataDir = resolveDataDir(lpparam, fallbackDataDir);
        try {
            trySetSelinuxPermissive();
//            hookDexFileBytecode(lpparam,dataDir);
//            hookDexFile(lpparam);
//            hookClassLoaders(lpparam);
//            hookInMemoryDexFile(lpparam);
//            hookFileOutput(lpparam);
            hookApplicationOnCreate(lpparam);

        }catch (Exception e){
            Log.e(TAG,e.toString());
        }

        // 注意：不再需要额外 hook Application.onCreate，因为已经过了 attach 阶段
    }

    // region ==================== SELinux ====================
    private static void trySetSelinuxPermissive() {
        if (selinuxToggled || !isRootAvailable()) return;
        try {
            Process getenforce = Runtime.getRuntime().exec("getenforce");
            try (BufferedReader reader = new BufferedReader(
                    new java.io.InputStreamReader(getenforce.getInputStream()))) {
                String mode = reader.readLine();
                getenforce.waitFor();
                if ("Enforcing".equalsIgnoreCase(mode)) {
                    Log.w(TAG, "[SELINUX] 🔒 Enforcing → attempting permissive...");
                    Process su = Runtime.getRuntime().exec("su");
                    try (DataOutputStream os = new DataOutputStream(su.getOutputStream())) {
                        os.writeBytes("setenforce 0\nexit\n");
                        os.flush();
                        if (su.waitFor() == 0) {
                            Log.i(TAG, "[SELINUX] ✅ Set to permissive!");
                            selinuxToggled = true;
                        }
                    }
                } else {
                    selinuxToggled = true;
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "[SELINUX] Failed", e);
        }
    }

    private static boolean isRootAvailable() {
        try {
            return Runtime.getRuntime().exec("which su").waitFor() == 0;
        } catch (Exception ignored) {
            return false;
        }
    }
    // endregion

    // region ==================== DexFile(byte[]) Hook ====================
    private void hookDexFileBytecode(XC_LoadPackage.LoadPackageParam lpparam,String dataDir) {
        try {
            Class<?> dexFileClass = lpparam.classLoader.loadClass("dalvik.system.DexFile");
            for (Constructor<?> ctor : dexFileClass.getDeclaredConstructors()) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    if (ctor.getParameterCount() >= 1 &&
                            ctor.getParameterTypes()[0] == byte[].class) {
                        XposedBridge.hookMethod(ctor, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) {
                                byte[] dexData = (byte[]) param.args[0];
                                if (dexData != null && dexData.length > 10000 &&
                                        dexData[0] == 'd' && dexData[1] == 'e' &&
                                        dexData[2] == 'x' && dexData[3] == '\n') {
                                    saveDexFromByteArray(dataDir, dexData);
                                }
                            }
                        });
                    }
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "Hook DexFile(byte[]) failed", e);
        }
    }

    private void saveDexFromByteArray(String dataDir, byte[] dexData) {
        if (dataDir == null) {
            Log.w(TAG, "dataDir is null, skip saving DEX");
            return;
        }
        try {
            File dir = new File(dataDir, "dumped_dex");
            if (!dir.exists()) dir.mkdirs();

            File outFile = new File(dir, "hooked_" + System.currentTimeMillis() + ".dex");
            try (FileOutputStream fos = new FileOutputStream(outFile)) {
                fos.write(dexData);
                fixDexChecksum(outFile.getAbsolutePath());
                Log.i(TAG, "✅ Hooked DEX saved: " + outFile.getAbsolutePath());
            }
        } catch (Exception e) {
            Log.e(TAG, "Failed to save hooked DEX", e);
        }
    }
    // endregion

    // region ==================== DexFile(String) & loadDex ====================
    private void hookDexFile(XC_LoadPackage.LoadPackageParam lpparam) throws ClassNotFoundException {
        Class<?> dexFileClass = Class.forName("dalvik.system.DexFile");

        XposedBridge.hookAllConstructors(dexFileClass, new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                if (param.args.length > 0 && param.args[0] instanceof String) {
                    handleDexPath((String) param.args[0], lpparam.packageName, "DexFile.<init>");
                }
            }
        });

        XposedHelpers.findAndHookMethod(
                dexFileClass, "loadDex", String.class, String.class, int.class,
                new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        handleDexPath((String) param.args[0], lpparam.packageName, "DexFile.loadDex");
                    }
                }
        );
    }
    // endregion

    // region ==================== ClassLoader Hooks ====================
    private void hookClassLoaders(XC_LoadPackage.LoadPackageParam lpparam) throws ClassNotFoundException {
        XposedBridge.hookAllConstructors(Class.forName("dalvik.system.DexClassLoader"), new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                if (param.args.length > 0 && param.args[0] instanceof String) {
                    handleDexPath((String) param.args[0], lpparam.packageName, "DexClassLoader.<init>");
                }
            }
        });

        XposedBridge.hookAllConstructors(Class.forName("dalvik.system.PathClassLoader"), new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                if (param.args.length > 0 && param.args[0] instanceof String) {
                    handleDexPath((String) param.args[0], lpparam.packageName, "PathClassLoader.<init>");
                }
            }
        });
    }
    // endregion

    // region ==================== InMemoryDexFile (Android 8+) ====================
    private void hookInMemoryDexFile(XC_LoadPackage.LoadPackageParam lpparam) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return;
        try {
            Class<?> inMemClass = Class.forName("dalvik.system.InMemoryDexFile");
            for (Constructor<?> ctor : inMemClass.getDeclaredConstructors()) {
                if (ctor.getParameterCount() == 1 && ctor.getParameterTypes()[0] == ByteBuffer.class) {
                    XposedBridge.hookMethod(ctor, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            Log.i(TAG, "[🔥 InMemoryDexFile created] Triggering memory dump");
                            triggerMemoryDump(lpparam.packageName, "inmem_direct");
                        }
                    });
                }
            }
        } catch (ClassNotFoundException ignored) {}
    }
    // endregion

    // region ==================== File Write Monitoring ====================
    private void hookFileOutput(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> fosClass = Class.forName("java.io.FileOutputStream");
            XposedBridge.hookAllConstructors(fosClass, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    if (param.args.length > 0 && param.args[0] instanceof String) {
                        String path = (String) param.args[0];
                        if (isSuspiciousWrite(path)) {
                            Log.i(TAG, "[📁 Suspicious write] " + path);
                            scheduleFileDump(path, lpparam.packageName);
                        }
                    }
                }
            });
        } catch (Throwable t) {
            Log.e(TAG, "Failed to hook FileOutputStream", t);
        }
    }

    private boolean isSuspiciousWrite(String path) {
        if (path == null) return false;
        String lower = path.toLowerCase();
        return lower.contains("ali") ||
                lower.endsWith(".png") ||
                lower.endsWith(".dat") ||
                lower.endsWith(".bin") ||
                (lower.contains("/cache/") && new File(path).getName().length() > 10);
    }

    private void scheduleFileDump(String path, String pkg) {
        new Thread(() -> {
            try {
                Thread.sleep(1500);
                File f = new File(path);
                if (f.exists() && f.length() > 100 * 1024) {
                    handleDexPath(path, pkg, "FileWriteMonitor");
                }
            } catch (InterruptedException ignored) {}
        }, "FileDump-" + System.currentTimeMillis()).start();
    }
    // endregion

    // region ==================== DEX 处理逻辑 ====================
    private void handleDexPath(String path, String pkg, String source) {
        if (path == null || path.isEmpty()) return;
        Set<String> dumped = dumpedPathsByPkg.computeIfAbsent(pkg, k -> new HashSet<>());
        if (dumped.contains(path)) return;
        dumped.add(path);

        Log.i(TAG, "[🔍 Hook] " + source + " → " + path);
        if (isAliSecurityDexPath(path)) {
            Log.i(TAG, "[🛡️ Ali DEX] " + path);
            copyAndFixDex(path, pkg);
        } else if (!path.startsWith("/system/")) {
            Log.i(TAG, "[📦 Generic DEX path] Triggering memory dump");
            triggerMemoryDump(pkg, "generic_" + System.currentTimeMillis());
        }
    }

    private static boolean isAliSecurityDexPath(String path) {
        if (path == null) return false;
        String p = path.toLowerCase();
        return p.contains("ali-s-v2") &&
                (p.endsWith(".png") || p.endsWith(".dat") || p.endsWith(".bin"));
    }
    // endregion

    // region ==================== DEX Dump & Fix ====================
    private static void copyAndFixDex(String srcPath, String pkg) {
        try {
            File src = new File(srcPath);
            if (!src.exists() || src.length() < 100 * 1024) return;

            File dir = new File("/data/data/" + pkg + "/dumped_dex/");
            dir.mkdirs();

            String name = "dump_" + System.currentTimeMillis() + "_" +
                    src.getName().replaceAll("\\.(png|dat|bin)$", ".dex");
            File dest = new File(dir, name);

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                Files.copy(src.toPath(), dest.toPath(),
                        StandardCopyOption.REPLACE_EXISTING);
            }
            fixDexChecksum(dest.getAbsolutePath());
            Log.i(TAG, "✅ DEX dumped: " + dest.getAbsolutePath());
        } catch (Exception e) {
            Log.e(TAG, "❌ Dump failed: " + srcPath, e);
        }
    }

    private static void fixDexChecksum(String path) {
        try {
            byte[] data;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                data = java.nio.file.Files.readAllBytes(new File(path).toPath());
            } else {
                // 兼容低版本
                File file = new File(path);
                data = new byte[(int) file.length()];
                try (FileInputStream fis = new FileInputStream(file)) {
                    fis.read(data);
                }
            }

            if (data.length < 40) return;

            Arrays.fill(data, 8, 32, (byte) 0); // clear checksum + signature
            int checksum = adler32(data, 12, data.length - 12);
            ByteBuffer.wrap(data, 8, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(checksum);

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                java.nio.file.Files.write(new File(path).toPath(), data);
            } else {
                try (FileOutputStream fos = new FileOutputStream(path)) {
                    fos.write(data);
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "Failed to fix checksum for: " + path, e);
        }
    }

    private static int adler32(byte[] buf, int off, int len) {
        int s1 = 1, s2 = 0;
        for (int i = off; i < off + len; i++) {
            s1 = (s1 + (buf[i] & 0xff)) % 65521;
            s2 = (s2 + s1) % 65521;
        }
        return (s2 << 16) | s1;
    }
    // endregion

    // region ==================== Memory Dump ====================
    private static void triggerMemoryDump(String pkg, String prefix) {
        if (!isDumping.compareAndSet(false, true)) {
            Log.i(TAG, "⚠️ Dump already in progress, skip.");
            return;
        }
        new Thread(() -> {
            try {
                Thread.sleep(10000);
                boolean success = NativeDumper.dumpAllDexFromMemory(pkg,true);
//                boolean success =  dumpAllLoadedDexFromArt(pkg);

                Log.i(TAG, "[GMEM] In-process dump result: " + success);
            } catch (Exception e) {
                Log.e(TAG, "[GMEM] In-process dump failed", e);
            } finally {
                isDumping.set(false); // 确保最终释放
            }
        }, "InProcDump").start();
    }
    // endregion
}