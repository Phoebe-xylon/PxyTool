package com.XposeHook;
import android.os.Build;
import android.util.Log;

import com.XposeHook.Module.Gadget;
import com.XposeHook.Module.Maps;
import com.XposeHook.Module.Qunar;
import com.XposeHook.Module.Sohu;
import com.XposeHook.Module.StackTrace;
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
import java.util.HashSet;
import java.util.Set;


import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class XposedModule implements IXposedHookLoadPackage  {
    private static final Set<String> hookedPackages = new HashSet<>();

    @Override
    public void handleLoadPackage(final XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        //maps文件hook
        Maps.getInstance().hookMethods(lpparam);
        //调用栈hook
        StackTrace.getInstance().hookMethods(lpparam);
        String targetPackage = readTargetPackage();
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
            //TODO 脱壳模块，未成功实现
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
                Sohu.getInstance().hookMethods(lpparam);
                break;
            default:
                break;

        }
    }

    public static String readTargetPackage() {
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