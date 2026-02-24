package com.XposeHook.Module;

import static com.XposeHook.utils.Utils.bytesToHex;
import static com.XposeHook.utils.Utils.decompress;
import static com.XposeHook.utils.Utils.mapToJsonString;

import android.util.Base64;
import android.util.Log;

import com.XposeHook.utils.CallId;
import com.XposeHook.utils.LogUtils;

import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Map;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class Qunar implements HookModuleIface {

    private static final String QUNAR_TAG = "qunarHook";

    private static final String LETTERS = "abcdefghijklmnopqrstuvwxyz";
    private static final SecureRandom random = new SecureRandom();


    public static HookModuleIface Instance;


    public static HookModuleIface getInstance() {
        Instance = new Qunar();
        return Instance;
    }
    @Override
    public  void hookMethods(final XC_LoadPackage.LoadPackageParam lpparam){
        XposedHelpers.findAndHookMethod("com.mqunar.network.QSSLSocketFactory$1", lpparam.classLoader, "checkServerTrusted", X509Certificate[].class, String.class,new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                param.setResult(null); // 或者设置为其他合适的返回值
                param.setThrowable(null); // 阻止抛出异常
                XposedBridge.log("【com.Qunar】QSSLSocketFactory$1 checkServerTrusted pass");

            }

        });

        XposedHelpers.findAndHookMethod("com.mqunar.libtask.ProxyConductor", lpparam.classLoader, "encodeContent", byte[].class,new XC_MethodHook() {

            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                String id = CallId.generateId();
                CallId.set(id);
                byte[] arg1 = (byte[]) param.args[0];
                Log.i(QUNAR_TAG,"[" + id + "] [BEFORE] ProxyConductor Base64 body:"+ Base64.encodeToString(decompress(arg1),0));
                super.beforeHookedMethod(param);
            }
            @Override
            protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                String id = CallId.get();
                if (id == null) {
                    id = "UNKNOWN"; // 用于调试异常情况
                }
                try {
                    Object result = param.getResult();
                    if (result == null) {
                        Log.i(QUNAR_TAG, "[" + id + "] [AFTER] ProxyConductor Result is null");
                        return;
                    }
                    if (result instanceof byte[]) {
                        byte[] byteArrayResult = (byte[]) result;
                        Log.i(QUNAR_TAG, "[" + id + "] [AFTER] ProxyConductor Result hex: " + bytesToHex(byteArrayResult));
                    } else {
                        Log.i(QUNAR_TAG, "[" + id + "] [AFTER] ProxyConductor Result is not byte[], it's: " + result.getClass().getName());
                    }
                } catch (Exception e) {
                    Log.e(QUNAR_TAG, "[" + id + "] [AFTER] ProxyConductor Result Error in afterHookedMethod", e);
                }
                super.afterHookedMethod(param);
            }


        });




        XposedHelpers.findAndHookMethod("com.mqunar.libtask.NetWorkInterceptor", lpparam.classLoader, "encodeContent", byte[].class,new XC_MethodHook() {

            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                String id = CallId.generateId();
                CallId.set(id);
                byte[] arg1 = (byte[]) param.args[0];
                Log.i(QUNAR_TAG,"[" + id + "] [BEFORE] NetWorkInterceptor Base64 body:"+ Base64.encodeToString(decompress(arg1),0));
                super.beforeHookedMethod(param);
            }
            @Override
            protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                String id = CallId.get();
                if (id == null) {
                    id = "UNKNOWN"; // 用于调试异常情况
                }
                try {
                    Object result = param.getResult();
                    if (result == null) {
                        Log.i(QUNAR_TAG, "[" + id + "] [AFTER] NetWorkInterceptor Result is null");
                        return;
                    }
                    if (result instanceof byte[]) {
                        byte[] byteArrayResult = (byte[]) result;
                        Log.i(QUNAR_TAG, "[" + id + "] [AFTER] NetWorkInterceptor Result hex: " + bytesToHex(byteArrayResult));
                    } else {
                        Log.i(QUNAR_TAG, "[" + id + "] [AFTER] NetWorkInterceptor Result is not byte[], it's: " + result.getClass().getName());
                    }
                } catch (Exception e) {
                    Log.e(QUNAR_TAG, "[" + id + "] [AFTER] NetWorkInterceptor Result Error in afterHookedMethod", e);
                }
                super.afterHookedMethod(param);
            }


        });

        XposedHelpers.findAndHookMethod("com.mqunar.libtask.NetWorkInterceptor", lpparam.classLoader, "buildRequetContent", byte[].class,new XC_MethodHook() {

            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                String id = CallId.generateId();
                CallId.set(id);
                byte[] arg1 = (byte[]) param.args[0];
                Log.i(QUNAR_TAG,"[" + id + "] [BEFORE] NetWorkInterceptor.buildRequetContent Base64 body:"+ Base64.encodeToString(arg1,0));
                super.beforeHookedMethod(param);
            }
            @Override
            protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                String id = CallId.get();
                if (id == null) {
                    id = "UNKNOWN"; // 用于调试异常情况
                }
                try {
                    Object result = param.getResult();
                    if (result == null) {
                        Log.i(QUNAR_TAG, "[" + id + "] [AFTER] NetWorkInterceptor.buildRequetContent Result is null");
                        return;
                    }
                    if (result instanceof byte[]) {
                        byte[] byteArrayResult = (byte[]) result;
                        Log.i(QUNAR_TAG, "[" + id + "] [AFTER] NetWorkInterceptor.buildRequetContent Result hex: " + bytesToHex(byteArrayResult));
                    } else {
                        Log.i(QUNAR_TAG, "[" + id + "] [AFTER] NetWorkInterceptor.buildRequetContent Result is not byte[], it's: " + result.getClass().getName());
                    }
                } catch (Exception e) {
                    Log.e(QUNAR_TAG, "[" + id + "] [AFTER] NetWorkInterceptor.buildRequetContent Result Error in afterHookedMethod", e);
                }
                super.afterHookedMethod(param);
            }


        });


        XposedHelpers.findAndHookMethod("qunar.lego.utils.Pitcher", lpparam.classLoader, "encodeContent", byte[].class,new XC_MethodHook() {

            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                String id = CallId.generateId();
                CallId.set(id);
                byte[] arg1 = (byte[]) param.args[0];
                Log.i(QUNAR_TAG,"[" + id + "] [BEFORE] Pitcher Base64 body:"+ Base64.encodeToString(decompress(arg1),0));
                super.beforeHookedMethod(param);
            }
            @Override
            protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                String id = CallId.get();
                if (id == null) {
                    id = "UNKNOWN"; // 用于调试异常情况
                }
                try {
                    Object result = param.getResult();
                    if (result == null) {
                        Log.i(QUNAR_TAG, "[" + id + "] [AFTER] Pitcher Result is null");
                        return;
                    }
                    if (result instanceof byte[]) {
                        byte[] byteArrayResult  = (byte[]) result;
                        Log.i(QUNAR_TAG, "[" + id + "] [AFTER] Pitcher Result hex: " + bytesToHex(byteArrayResult));
                    } else {
                        Log.i(QUNAR_TAG, "[" + id + "] [AFTER] Pitcher Result is not byte[], it's: " + result.getClass().getName());
                    }
                } catch (Exception e) {
                    Log.e(QUNAR_TAG, "[" + id + "] [AFTER] Pitcher Result Error in afterHookedMethod", e);
                }
                super.afterHookedMethod(param);
            }


        });


        try {
            // 1. 获取外层类和内部 Builder 类
            ClassLoader cl = lpparam.classLoader;
            Class<?> pitcherRequestClass = cl.loadClass("qunar.lego.utils.PitcherRequest");
            Class<?> builderClass = cl.loadClass("qunar.lego.utils.PitcherRequest$Builder");

            // 2. Hook 私有构造函数: PitcherRequest(Builder)
            // 注意：构造函数在反射中用 "<init>" 表示
            XposedHelpers.findAndHookConstructor(
                    pitcherRequestClass,
                    builderClass,  // 参数类型：Builder
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                            String id = CallId.generateId();
                            CallId.set(id);
                            // param.args[0] 就是传入的 Builder 实例（类型是 Object）
                            Object builderInstance = param.args[0];


                            // ✅ 现在你可以安全地操作这个 Builder 对象！
                            // 示例：读取 Builder 中的某个私有字段，比如 url、params 等

                            // 假设 Builder 有一个私有字段: private String apiUrl;
                            try {
//                                    builder.routeType
                                String routeType =  (String)XposedHelpers.getObjectField(builderInstance, "routeType");
                                Map<String, String> contentMap = (Map<String, String>) XposedHelpers.getObjectField(builderInstance, "contentMap");
                                byte[] content = (byte[]) XposedHelpers.getObjectField(builderInstance, "content");
                                List<Object> formParts = (List<Object>) XposedHelpers.getObjectField(builderInstance, "formParts");
                                if (contentMap != null) {
                                    LogUtils.i(QUNAR_TAG+1,"[" + id + "] [BEFOR]PitcherRequest map.init: " + mapToJsonString(contentMap)+";routeType:"+routeType);
                                } else if (content != null) {
                                    LogUtils.i(QUNAR_TAG+1,"[" + id + "] [BEFOR]PitcherRequest content.init: " + Base64.encodeToString(content,0)+";routeType:"+routeType);
                                } else {
                                    LogUtils.i(QUNAR_TAG+1,"[" + id + "] [BEFOR]PitcherRequest content.formParts: " + formParts+";routeType:"+routeType);
                                }
                            } catch (Throwable t) {
                                XposedBridge.log("[" + id + "] [BEFOR] PitcherRequest error "+t);
                            }

                        }

                        @Override
                        protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                            String id = CallId.generateId();
                            CallId.set(id);
                            Object PitcherRequest = param.thisObject;
                            byte[] content = (byte[]) XposedHelpers.getObjectField(PitcherRequest, "content");
                            LogUtils.i(QUNAR_TAG+1,"[" + id + "] [AFTER]PitcherRequest.content: " + Base64.encodeToString(content,0));
                            super.afterHookedMethod(param);
                        }
                    }


            );
            XposedHelpers.findAndHookMethod("com.mqunar.atomenv.GlobalEnv", lpparam.classLoader, "getUserName", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    super.beforeHookedMethod(param);
                }
                @Override
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    super.afterHookedMethod(param);
                        StringBuilder sb = new StringBuilder();
                        for (int i = 0; i < random.nextInt(2)+2; i++) {
                            sb.append(LETTERS.charAt(random.nextInt(LETTERS.length())));

                    }
                    param.setResult(sb.toString());
                }
            });
            XposedHelpers.findAndHookMethod("com.mqunar.atomenv.GlobalEnv", lpparam.classLoader, "getUserId", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    super.beforeHookedMethod(param);
                }
                @Override
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    super.afterHookedMethod(param);
                    param.setResult("0");
                }
            });



        } catch (ClassNotFoundException e) {
            XposedBridge.log("Class not found: " + e.getMessage());
        }



//            XposedHelpers.findAndHookConstructor("qunar.lego.utils.content.NormalContentStruct", lpparam.classLoader,  Map.class,new XC_MethodHook() {
//                @Override
//                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
//                    String id = CallId.generateId();
//                    CallId.set(id);
//                    Map<String,String> map = (Map<String, String>) param.args[0];
//                    // 获取构造完成的对象实例（this）
//                    Object normalContentStructInstance = param.thisObject;
//                    // 调用 public byte[] pack()
//                    byte[] result = (byte[]) XposedHelpers.callMethod(normalContentStructInstance, "pack");
//                    // 打印结果
//                    LogUtils.i(QUNAR_TAG,"[" + id + "] [AFTER]NormalContentStruct map.init: " + mapToJsonString(map));
//                    Log.i(QUNAR_TAG,"[" + id + "] [AFTER]NormalContentStruct map.init.pack(): " + Base64.encodeToString(result,0));
//                    super.afterHookedMethod(param);
//                }
//            });
//
//            XposedHelpers.findAndHookConstructor("qunar.lego.utils.content.TransferContentStruct", lpparam.classLoader, byte[].class, String.class,String.class,new XC_MethodHook() {
//                @Override
//                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
//                    String id = CallId.generateId();
//                    CallId.set(id);
//                    byte[] arg1 = (byte[]) param.args[0];
//                    String arg2 = (String) param.args[1];
//                    String arg3 = (String) param.args[2];
//                    // 获取构造完成的对象实例（this）
//                    Object transferContentStructInstance = param.thisObject;
//                    // 调用 public byte[] pack()
//                    byte[] result = (byte[]) XposedHelpers.callMethod(transferContentStructInstance, "pack");
//                    // 打印结果
//                    LogUtils.i(QUNAR_TAG,"[" + id + "] [AFTER]TransferContentStruct init arg1: " + Base64.encodeToString(arg1,0)+";arg2:"+arg2+";arg3:"+arg3);
//                    Log.i(QUNAR_TAG,"[" + id + "] [AFTER]TransferContentStruct.init.pack(): " + Base64.encodeToString(result,0));
//                    super.afterHookedMethod(param);
//                }
//            });
    }
}
