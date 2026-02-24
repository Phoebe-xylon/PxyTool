package com.XposeHook.Module;

import android.app.Application;
import android.util.Log;
import java.io.File;
import java.io.FileOutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.security.MessageDigest;
import java.util.Map;
import java.util.zip.Adler32;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class DexDumpHook implements HookModuleIface {
    private static final String TAG = "ActiveDexDumper";
    private static volatile boolean dumpTriggered = false;

    public static DexDumpHook Instance;


    @Override
    public  void hookMethods(final XC_LoadPackage.LoadPackageParam lpparam) {
        // 只在主进程执行
        if (!lpparam.processName.equals(lpparam.packageName)) {
            log("Skipped non-main process: " + lpparam.processName);
            return;
        }

        XposedHelpers.findAndHookMethod(
                Application.class,
                "onCreate",
                new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        if (dumpTriggered) {
                            log("Dump already triggered, skip.");
                            return;
                        }
                        dumpTriggered = true;

                        Application app = (Application) param.thisObject;
                        triggerDumpAfterDelay(app, 15000); // 延长至 15 秒，适应航旅纵横
                    }
                }
        );
    }

    public static HookModuleIface getInstance() {
        Instance = new DexDumpHook();
        return Instance;
    }

    private static void triggerDumpAfterDelay(Application app, long delayMs) {
        new Thread(() -> {
            try {
                log("Waiting " + delayMs + "ms for decryption in main process...");
                Thread.sleep(delayMs);

                ClassLoader cl = app.getClassLoader();
                if (cl == null) {
                    log("ClassLoader is null");
                    return;
                }
                log("ClassLoader class: " + cl.getClass().getName());

                dumpAllDexFromClassLoader(cl, app);

            } catch (Exception e) {
                log("💥 Top-level error in dump thread: " + e.toString());
                e.printStackTrace();
            }
        }, "DexDumpThread").start();
    }

    private static void dumpAllDexFromClassLoader(ClassLoader cl, Application app) {
        try {
            log("🔍 Starting DEX dump...");

            // === Step 1: 获取 pathList（尝试混淆名）===
            Object pathList = findFieldWithFallback(cl,
                    new String[]{"pathList", "a", "b", "c", "mPathList", "f9876"},
                    "pathList"
            );
            if (pathList == null) {
                log("💥 Failed to get pathList. Aborting.");
                return;
            }

            // === Step 2: 获取 dexElements（尝试混淆名）===
            Object[] dexElements = (Object[]) findFieldWithFallback(pathList,
                    new String[]{"dexElements", "a", "b", "d", "elements", "mElements", "f1234"},
                    "dexElements"
            );
            if (dexElements == null || dexElements.length == 0) {
                log("💥 dexElements is null or empty. Total: " +
                        (dexElements == null ? "null" : dexElements.length));
                return;
            }

            log("📦 Found " + dexElements.length + " DEX elements.");

            // === Step 3: 遍历每个 element ===
            for (int i = 0; i < dexElements.length; i++) {
                try {
                    Object element = dexElements[i];
                    if (element == null) continue;

                    // 尝试获取 dexFile 字段（可能被混淆）
                    Object dexFileObj = null;
                    String[] dexFieldNames = {"dexFile", "a", "b", "f5678", "mDexFile", "c"};
                    for (String name : dexFieldNames) {
                        try {
                            dexFileObj = XposedHelpers.getObjectField(element, name);
                            if (dexFileObj != null) {
                                log("✅ DEX[" + i + "] found via field: " + name);
                                break;
                            }
                        } catch (Exception ignored) {}
                    }

                    if (dexFileObj == null) {
                        log("⚠️ DEX[" + i + "] dexFile is null or not found.");
                        continue;
                    }

                    byte[] dexBytes = extractDexBytes(dexFileObj);
                    if (dexBytes == null || dexBytes.length < 100) {
                        log("⚠️ DEX[" + i + "] extracted bytes too small: " +
                                (dexBytes == null ? "null" : dexBytes.length));
                        continue;
                    }

                    // 修复 DEX 头
                    byte[] fixedDex = fixDexHeader(dexBytes);
                    if (fixedDex == null) {
                        log("⚠️ Skipping DEX[" + i + "] due to fix failure");
                        continue;
                    }

                    // === Step 4: 保存到文件 ===
                    File dir = new File(app.getFilesDir().getParent(), "dump_dex");
                    dir.mkdirs();
                    File outFile = new File(dir, "memory_dump_" + i + ".dex");
                    try (FileOutputStream fos = new FileOutputStream(outFile)) {
                        fos.write(dexBytes);
                    }
                    log("✅ Saved DEX " + i + " (" + dexBytes.length + " bytes) to: " + outFile.getAbsolutePath());

                } catch (Exception eInner) {
                    log("⚠️ Error processing DEX[" + i + "]: " + eInner.toString());
                }
            }

        } catch (Exception e) {
            log("💥 Fatal error in dumpAllDexFromClassLoader: " + e.toString());
            e.printStackTrace();
        }
    }

    // 尝试从对象中按优先级获取字段
    private static Object findFieldWithFallback(Object obj, String[] candidates, String fieldNameDesc) {
        for (String name : candidates) {
            try {
                Object value = XposedHelpers.getObjectField(obj, name);
                if (value != null) {
                    log("✅ Found " + fieldNameDesc + " via: " + name);
                    return value;
                }
            } catch (Exception ignored) {}
        }
        log("❌ All attempts failed to get " + fieldNameDesc);
        return null;
    }

    // 核心：安全提取 DEX 字节（兼容 Android 5 ~ 14）
    private static byte[] extractDexBytes(Object dexFileObj) {
        log("🔍 Trying to extract DEX from: " + dexFileObj.getClass().getName());

        try {
            // 获取系统版本
            int sdkInt = android.os.Build.VERSION.SDK_INT;
            log("📱 SDK_INT = " + sdkInt);

            if (sdkInt >= 26) {
                // === Android 8.0+ (Oreo and above) ===
                return extractDexFromCookie(dexFileObj);
            } else {
                // === Android 7.0 and below ===
                return extractDexLegacy(dexFileObj);
            }

        } catch (Exception e) {
            log("💥 FATAL in extractDexBytes: " + e.toString());
            e.printStackTrace();
            return null;
        }
    }

    // --- Android 8.0+ ---
    private static byte[] extractDexFromCookie(Object dexFileObj) throws Exception {
        Field mCookieField = XposedHelpers.findField(dexFileObj.getClass(), "mCookie");
        Object cookie = mCookieField.get(dexFileObj);
        log("🍪 mCookie type: " + (cookie == null ? "null" : cookie.getClass().getName()));

        if (!(cookie instanceof long[])) {
            log("⚠️ Expected long[] for mCookie on Android >=8.0");
            return null;
        }

        long[] arr = (long[]) cookie;
        if (arr.length == 0 || arr[0] == 0) {
            log("⚠️ Invalid cookie array");
            return null;
        }

        Method getBytesStatic = dalvik.system.DexFile.class.getMethod("getBytes", long.class);
        Object resultObj = getBytesStatic.invoke(null, arr[0]);
        return (byte[]) resultObj;
    }

    // --- Android 7.0 and below ---
    private static byte[] extractDexLegacy(Object dexFileObj) throws Exception {
        // 尝试获取 mFileName（DEX 文件路径）
        String fileName = null;
        try {
            fileName = (String) XposedHelpers.getObjectField(dexFileObj, "mFileName");
            log("📁 mFileName = " + fileName);
        } catch (Exception e) {
            log("⚠️ Failed to get mFileName");
        }

        if (fileName != null && new File(fileName).exists()) {
            // 直接从文件读取（适用于未加固 App）
            log("📥 Reading DEX from file: " + fileName);
            return readFileToBytes(fileName);
        }

        // 如果文件不存在（如内存加载的 DEX），尝试 mRawDexFile（byte[]）
        try {
            Object rawDex = XposedHelpers.getObjectField(dexFileObj, "mRawDexFile");
            if (rawDex instanceof byte[]) {
                log("📥 Found mRawDexFile (byte[])");
                return (byte[]) rawDex;
            }
        } catch (Exception ignored) {}

        // 某些 ROM 可能叫 mInternalCookie（File 对象）
        try {
            Object internalCookie = XposedHelpers.getObjectField(dexFileObj, "mInternalCookie");
            if (internalCookie instanceof java.io.File) {
                String path = ((java.io.File) internalCookie).getAbsolutePath();
                if (new File(path).exists()) {
                    log("📥 Reading from mInternalCookie file: " + path);
                    return readFileToBytes(path);
                }
            }
        } catch (Exception ignored) {}

        log("❌ All legacy extraction methods failed.");
        return null;
    }

    // 工具方法：读取文件为 byte[]
    private static byte[] readFileToBytes(String path) throws java.io.IOException {
        java.io.File file = new java.io.File(path);
        byte[] buffer = new byte[(int) file.length()];
        java.io.FileInputStream fis = new java.io.FileInputStream(file);
        fis.read(buffer);
        fis.close();
        return buffer;
    }

    // 修复 DEX 文件头（checksum + signature）
    private static byte[] fixDexHeader(byte[] dex) {
        if (dex == null || dex.length < 0x70) {
            log("⚠️ DEX too short to fix header");
            return dex;
        }

        try {
            // 1. 检查 magic
            String magic = new String(dex, 0, 4);
            if (!"dex\n".equals(magic)) {
                log("⚠️ Not a DEX file (magic mismatch): " + magic);
                return dex;
            }

            // 2. 计算 SHA-1 (signature) for data starting at 0x20
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            sha1.update(dex, 0x20, dex.length - 0x20);
            byte[] signature = sha1.digest(); // 20 bytes

            // 3. 写入 signature at 0x0C
            System.arraycopy(signature, 0, dex, 0x0C, 20);

            // 4. 计算 Adler32 for data starting at 0x08 (skip magic)
            Adler32 adler = new Adler32();
            adler.update(dex, 0x08, dex.length - 0x08);
            int checksum = (int) adler.getValue();

            // 5. 写入 checksum at 0x08 (little-endian)
            dex[0x08] = (byte) (checksum & 0xFF);
            dex[0x09] = (byte) ((checksum >> 8) & 0xFF);
            dex[0x0A] = (byte) ((checksum >> 16) & 0xFF);
            dex[0x0B] = (byte) ((checksum >> 24) & 0xFF);

            log("✅ Fixed DEX header: checksum=0x" + Integer.toHexString(checksum));

        } catch (Exception e) {
            log("💥 Failed to fix DEX header: " + e.toString());
            e.printStackTrace();
        }

        return dex;
    }

    private static void log(String msg) {
        Log.i(TAG, msg);
        XposedBridge.log(TAG + ": " + msg);
    }
}