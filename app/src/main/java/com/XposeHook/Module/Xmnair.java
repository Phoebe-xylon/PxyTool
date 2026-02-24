package com.XposeHook.Module;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class Xmnair implements HookModuleIface  {


    public static HookModuleIface Instance;


    public static HookModuleIface getInstance() {
        Instance = new Xmnair();
        return Instance;
    }
    @Override
    public  void hookMethods(final XC_LoadPackage.LoadPackageParam lpparam){
        XposedBridge.log("【com.ecommerce.xmnair】hookstart:");
        XposedHelpers.findAndHookMethod("com.ishumei.smantifraud.SmAntiFraud$SmOption", lpparam.classLoader, "setPublicKey", java.lang.String.class,new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                param.args[0]="MIIDZzCCAk+gAwIBAgIEcJ/3nzANBgkqhkiG9w0BAQsFADBkMQswCQYDVQQGEwJDTjEPMA0GA1UECBMGRnVqaWFuMQ8wDQYDVQQHEwZYaWFtZW4xCzAJBgNVBAoTAklUMRIwEAYDVQQLEwlYaWFtZW5BaXIxEjAQBgNVBAMTCVNoZW4gR2FuZzAeFw0yNTA0MjkwNzE0MzJaFw0zNTA0MjcwNzE0MzJaMGQxCzAJBgNVBAYTAkNOMQ8wDQYDVQQIEwZGdWppYW4xDzANBgNVBAcTBlhpYW1lbjELMAkGA1UEChMCSVQxEjAQBgNVBAsTCVhpYW1lbkFpcjESMBAGA1UEAxMJU2hlbiBHYW5nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAi9WY1qHAZ+NPVPxDOYQLxWcF2Ymhd8vZJCkbBq9sr2WiaujuMSBUrW3Ss9txiVFK5vduwu8hKGGmdMoIDI6h6iMWH0CFuyFptktSDx4idUlaXqz/BDHfHHqVXnWvVsdp8tBHXQFX51fmwvixkconGie0a565wFS0nQ9iaVlm5EiudrUUCt0uGNs34HOE/YGyJU1VLx1sS31F3v+IfnPEJpPWR14qFZYQXLHQYnbXHF/JgdNbm9/QUV0Q96Wyagg33fb27vaPsS2Nu5pXYsaGS46bAAwCn5XtS9kNtJIP1rEnKhfSAGDV4h5d60SapW3+7wYop5eOuJqYSTPa7kAUcQIDAQABoyEwHzAdBgNVHQ4EFgQUpkZFDtJfdOwUFOTY7cOA/k1rQ1swDQYJKoZIhvcNAQELBQADggEBAFdkpAgv9f0T6Yc1smpsj/Nihfi8w7r2JZQ5JvqmSLKvnHvqcFaO5YvNeRC8qfN2oO/8h7apK50tmoz7ze+Iyav8a/ZdgqRpk9Nk6TNjyZXDQOA7p0quFq3u7SoQZD3qUzDIUL01HmibVu7Rg71SyZz7Xqlj5XpAvlj53o7k73Lqmip3blJiZev4ugxI+2tWTB5cTmE+3aXSDkLYMsqog+HFCgvUeRne71db4VRZtL7LZvKNRx2y1QiH6r2F2nIGq+M6qPM4ghtH0JPH7kSlcfwTDroar4Y+dVNJqK22+UqxqTubJajSg3wkUrPg5jZldc9uDNUpzfS4wGaH4fFdcEw=";
                XposedBridge.log("【MF】SmAntiFraud$SmOption setPublicKey ok");
                super.beforeHookedMethod(param);

            }

        });
    }
}
