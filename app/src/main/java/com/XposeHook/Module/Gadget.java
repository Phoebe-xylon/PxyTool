package com.XposeHook.Module;

import android.app.Application;
import android.util.Log;

import com.XposeHook.XposedModule;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class Gadget implements HookModuleIface {

    private static final AtomicBoolean TriggeredOnce = new AtomicBoolean(false);


    public static HookModuleIface getInstance() {
        return new Gadget();
    }

    private static final String TAG = "Gadget";
    @Override
    public void hookMethods(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> appClass = Class.forName("android.app.Application");
            XposedHelpers.findAndHookMethod(appClass, "onCreate", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                        Log.i(TAG, "Application.onCreate → trigger(FIRST TIME ONLY)");
                        loadFridaGadgetIfNeeded((Application) param.thisObject);
                }
            });
        } catch (Throwable t) {
            Log.e(TAG, "Failed to hook Application.onCreate", t);
        }

    }

    private static void loadFridaGadgetIfNeeded(Application app) {
        try {
            // 检查是否已加载（避免重复）
            if (TriggeredOnce.get()) return;
            copyAndLoadGadget(app);

            File soFile = new File(app.getFilesDir(), "libGg.so");
            String soPath = soFile.getPath();
            if (!soFile.exists()) {
                Log.e(TAG,"⚠️ Frida Gadget not found at: " + soPath);
                return;
            }

            // 设置可执行权限（某些系统需要）
            soFile.setReadable(true, false);
            soFile.setExecutable(true, false);

            // 使用反射调用 System.load() —— 更可靠
            java.lang.reflect.Method loadMethod = Runtime.getRuntime().getClass()
                    .getMethod("load", String.class);
            loadMethod.invoke(Runtime.getRuntime(), soPath);

            Log.i(TAG,"✅ Frida Gadget loaded from: " + soPath);
            TriggeredOnce.set(true);
        } catch (Exception e) {
            Log.e(TAG,"💥 Failed to load Frida Gadget: " + e.toString());
            e.printStackTrace();
        }
    }


    private static void copyAndLoadGadget(Application targetApp) {
        // 获取目标 App 的私有 files 目录
        File gadgetFile = new File(targetApp.getFilesDir(), "libGg.so");

        if (!gadgetFile.exists()) {
            try {
                // 从当前 Xposed 模块的 assets 中读取（模块 APK 内置）
                InputStream is = Objects.requireNonNull(XposedModule.class.getClassLoader())
                        .getResourceAsStream("assets/frida-gadget-16.1.4-android-arm64.so");

                if (is == null) {
                    Log.e(TAG, "❌ Asset not found!");
                    return;
                }

                FileOutputStream fos = new FileOutputStream(gadgetFile);
                byte[] buffer = new byte[4096];
                int read;
                while ((read = is.read(buffer)) != -1) {
                    fos.write(buffer, 0, read);
                }
                fos.close();
                is.close();

                // 关键：设置可执行权限
                if (!gadgetFile.setExecutable(true, false)) {
                    Log.e(TAG, "❌ Failed to set executable");
                    return;
                }

                Log.i(TAG, "✅ Gadget saved to: " + gadgetFile.getAbsolutePath());

            } catch (Exception e) {
                Log.e(TAG, "💥 Extract failed: " + e.toString());
            }
        }

    }



}
