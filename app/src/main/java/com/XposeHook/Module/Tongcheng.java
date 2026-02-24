package com.XposeHook.Module;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class Tongcheng implements HookModuleIface  {

    public static HookModuleIface Instance;


    public static HookModuleIface getInstance() {
        Instance = new Tongcheng();
        return Instance;
    }
    @Override
    public void hookMethods(final XC_LoadPackage.LoadPackageParam lpparam){
        XposedHelpers.findAndHookMethod("com.elong.hotel.network.framework.encrypt.HotelNetEncryptUtils", lpparam.classLoader, "a", new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                super.beforeHookedMethod(param);
            }
            @Override
            protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                param.setResult("9a539259-29e0-4d");
                super.afterHookedMethod(param);
            }
        });
    }
}
