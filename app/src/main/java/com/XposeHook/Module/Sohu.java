package com.XposeHook.Module;

import android.app.Application;
import android.content.pm.ApplicationInfo;
import android.os.Debug;
import android.util.Log;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class Sohu implements HookModuleIface {
    public static HookModuleIface getInstance() {
        return new Gadget();
    }

    private static final String TAG = "Sohu";
    @Override
    public void hookMethods(XC_LoadPackage.LoadPackageParam lpparam) {
        // 1. Hook ApplicationInfo.flags，移除 FLAG_DEBUGGABLE (0x2)
        hookApplicationInfoFlags(lpparam);

        // 2. Hook Debug.isDebuggerConnected() 返回 false
        hookIsDebuggerConnected();

        // 3. Hook 可能的自定义检测方法（如 gt95979c, gc96979c）
        hookCustomDetectionMethods(lpparam);
    }


    private void hookApplicationInfoFlags(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> appInfoClass = ApplicationInfo.class;
            XposedHelpers.findAndHookMethod(Application.class, "getApplicationInfo", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    ApplicationInfo info = (ApplicationInfo) param.getResult();
                    if (info != null) {
                        // 清除 FLAG_DEBUGGABLE (bit 1)
                        info.flags &= ~ApplicationInfo.FLAG_DEBUGGABLE;
                        param.setResult(info);
                        Log.i(TAG,"[XposedBypass] Cleared FLAG_DEBUGGABLE");
                    }
                }
            });
        } catch (Exception e) {
            Log.i(TAG,"[XposedBypass] Failed to hook ApplicationInfo.flags: " + e.getMessage());
        }
    }

    private void hookIsDebuggerConnected() {
        try {
            XposedHelpers.findAndHookMethod(Debug.class, "isDebuggerConnected", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    param.setResult(false); // 强制返回 false
                    Log.i(TAG,"[XposedBypass] Hooked Debug.isDebuggerConnected -> false");
                }
            });
        } catch (Exception e) {
            Log.i(TAG,"[XposedBypass] Failed to hook Debug.isDebuggerConnected: " + e.getMessage());
        }
    }

    private void hookCustomDetectionMethods(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            // 尝试 Hook HyApp.gt95979c() —— 返回 false 表示未检测到风险
            Class<?> hyAppClass = lpparam.classLoader.loadClass("hy.sohu.com.app.HyApp");
            XposedHelpers.findAndHookMethod(hyAppClass, "gt95979c", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    param.setResult(false); // 假装没检测到 Xposed/调试器
                    Log.i(TAG,"[XposedBypass] Hooked HyApp.gt95979c -> false");
                }
            });

            // Hook gc96979c() —— 可能返回 Context，但也可伪造
            // 如果该方法用于获取上下文后做进一步检测，可考虑返回原始 Context 或空
            // 但通常不需要，因为上层已清除 flags

        } catch (ClassNotFoundException e) {
            Log.i(TAG,"[XposedBypass] HyApp class not found: " + e.getMessage());
        } catch (Exception e) {
            Log.i(TAG,"[XposedBypass] Failed to hook custom methods: " + e.getMessage());
        }
    }
}
