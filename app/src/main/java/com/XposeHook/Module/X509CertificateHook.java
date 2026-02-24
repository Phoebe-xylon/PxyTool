package com.XposeHook.Module;

import org.jetbrains.annotations.Contract;

import java.security.SecureRandom;
import java.security.cert.X509Certificate;

import javax.net.ssl.KeyManager;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;
public class X509CertificateHook implements HookModuleIface{


    public static HookModuleIface getInstance() {
        return new X509CertificateHook();
    }

    private static final String TAG = "X509CertificateHook";
    @Override
    public void hookMethods(XC_LoadPackage.LoadPackageParam lpparam) {
        XposedHelpers.findAndHookMethod(
                "javax.net.ssl.SSLContext",
                lpparam.classLoader,
                "init",
                KeyManager[].class,
                TrustManager[].class,
                SecureRandom.class,
                new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        TrustManager[] trustManagers = new TrustManager[]{
                                new X509TrustManager() {
                                    @Override
                                    public void checkClientTrusted(X509Certificate[] chain, String authType) {
                                    }

                                    @Override
                                    public void checkServerTrusted(X509Certificate[] chain, String authType) {
                                    }

                                    @Override
                                    public X509Certificate[] getAcceptedIssuers() {
                                        return new X509Certificate[0];
                                    }
                                }
                        };
                        XposedBridge.log("【XposedHook】Intercepted trustmanager request");
                        param.args[1] = trustManagers;
                    }

                }
        );



    }
}
