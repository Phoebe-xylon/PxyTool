package com.XposeHook.Module;

import static com.XposeHook.XposedModule.readTargetPackage;

import android.util.Log;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileReader;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class Maps implements HookModuleIface  {
    public static HookModuleIface getInstance() {
        return new Maps();
    }

    private static final String TAG = "MapsJavaHook";
    @Override
    public void hookMethods(XC_LoadPackage.LoadPackageParam lpparam) {
        XposedHelpers.findAndHookConstructor(FileInputStream.class, String.class, new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                String originalPath = (String) param.args[0];
                if (originalPath != null && originalPath.equals("/proc/self/maps")) {
                    Log.i(TAG,lpparam.packageName+" reading /proc/self/maps");
                    // 重定向到伪造文件
                    String fakePath = "/data/data/" + lpparam.packageName + "/files/fake_maps";
                    File fakeFile = new File(fakePath);
                    if (fakeFile.exists()){
                        param.args[0] = fakePath; // 直接替换参数！
                        Log.i(TAG,lpparam.packageName+" Redirect /proc/self/maps to " + fakePath);
                    }



                }
            }
        });

        XposedHelpers.findAndHookConstructor(FileReader.class, String.class, new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                String path = (String) param.args[0];
                if (path != null && path.equals("/proc/self/maps")) {
                    Log.i(TAG,lpparam.packageName+" reading /proc/self/maps");
                    String fakePath = "/data/data/" + lpparam.packageName + "/files/fake_maps";
                    File fakeFile = new File(fakePath);
                    if (fakeFile.exists()){
                        param.args[0] = fakePath; // 直接替换参数！
                        Log.i(TAG,lpparam.packageName+" Redirect /proc/self/maps to " + fakePath);
                    }
                }
            }
        });

    }
}
