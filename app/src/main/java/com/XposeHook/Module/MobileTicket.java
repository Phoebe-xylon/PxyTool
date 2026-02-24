package com.XposeHook.Module;

import java.util.Arrays;
import java.util.Map;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class MobileTicket implements HookModuleIface {

    public static HookModuleIface Instance;


    public static HookModuleIface getInstance() {
        Instance = new MobileTicket();
        return Instance;
    }
    @Override
     public  void hookMethods(final XC_LoadPackage.LoadPackageParam lpparam){
         XposedHelpers.findAndHookMethod("com.alipay.mobile.nebulaappproxy.api.rpc.H5SimpleRpcService", lpparam.classLoader, "executeRPC", java.lang.String.class, java.lang.String.class, Map.class, new XC_MethodHook() {
             @Override
             protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                 String str = (String) param.args[0];
                 String str2 = (String) param.args[1];
                 Map<String, String> map = (Map<String, String>) param.args[2];
                 XposedBridge.log("【XposeHook】executeRPC() method parameters:");
                 XposedBridge.log("【XposeHook】H5SimpleRpcService：【入参】" + str);
                 XposedBridge.log("【XposeHook】H5SimpleRpcService：【入参】" + str2);
                 XposedBridge.log("【XposeHook】H5SimpleRpcService：【入参】" + map);
                 super.beforeHookedMethod(param);
             }
             @Override
             protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                 String str = (String) param.args[0];
                 XposedBridge.log("【XposeHook】executeRPC() method return value: ");
                 XposedBridge.log("【XposeHook】H5SimpleRpcService：【出参】" + str);
                 super.afterHookedMethod(param);
             }
         });

         XposedHelpers.findAndHookMethod("com.alipay.mobile.common.netsdkextdepend.security.DefaultSecurityManager", lpparam.classLoader, "encrypt", byte[].class, new XC_MethodHook() {
             @Override
             protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                 byte[] data = (byte[]) param.args[0];
                 XposedBridge.log("【XposeHook】encrypt：【入参】" + Arrays.toString(data));

                 XposedBridge.log("【XposeHook】LoginLoginPostReq：【入参】" + param.args[1].toString() );
                 XposedBridge.log("【XposeHook】LoginLoginPostReq：【入参】" + param.args[2].toString() );
                 super.beforeHookedMethod(param);
             }
             @Override
             protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                 byte[] data = (byte[]) param.args[0];
                 XposedBridge.log("【XposeHook】encrypt：【出参】" + Arrays.toString(data));
                 super.afterHookedMethod(param);
             }
         });


    }
}
