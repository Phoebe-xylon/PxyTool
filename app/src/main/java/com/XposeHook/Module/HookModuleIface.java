package com.XposeHook.Module;

import de.robv.android.xposed.callbacks.XC_LoadPackage;

public interface HookModuleIface {
    void hookMethods(XC_LoadPackage.LoadPackageParam lpparam);

//    HookModuleIface getInstance();
}
