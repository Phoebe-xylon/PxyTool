package com.XposeHook.Module;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class Vzcom implements HookModuleIface {


    public static HookModuleIface Instance;


    public static HookModuleIface getInstance() {
        Instance = new Vzcom();
        return Instance;
    }
    @Override
    public void hookMethods(final XC_LoadPackage.LoadPackageParam lpparam){
        XposedBridge.log("【vzcom】hookstart:");
        XposedHelpers.findAndHookMethod("com.pairip.licensecheck.LicenseClient", lpparam.classLoader, "connectToLicensingService", new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
//                    super.beforeHookedMethod(param);
                param.setResult(null); // 或者设置为其他合适的返回值
                XposedBridge.log("【vzcom】LicenseClient connectToLicensingService pass");

            }

        });

        XposedHelpers.findAndHookMethod("com.feeyo.vz.core", lpparam.classLoader, "g", new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param){
//                    super.beforeHookedMethod(param);
                XposedBridge.log("【vzcom】签名入参，str1:"+param.args[0]+",str2:"+param.args[1]+",str3:"+param.args[2]);

            }

        });
    }
}
