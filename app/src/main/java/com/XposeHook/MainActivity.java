package com.XposeHook;

import androidx.appcompat.app.AppCompatActivity;

import android.app.Application;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;
import android.widget.Toast;

import com.XposeHook.Config.Config;

import java.io.File;
import java.io.FileOutputStream;
import java.io.FileWriter;
import java.io.InputStream;

public class MainActivity extends AppCompatActivity {

    static {
        System.loadLibrary("pxylib");
    }

    private static final String TAG = "MainActivity";



    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Log.i(TAG,"onCreate");
        setContentView(R.layout.activity_main);


        // 找到按钮
        Button dumpButton = findViewById(R.id.dumpButton);
        EditText editText = findViewById(R.id.editTextPackageName);

        dumpButton.setOnClickListener(v -> {
            String pkg = editText.getText().toString();
            if (pkg == null || pkg.isEmpty()) {
                Toast.makeText(this,"please input packageName!", Toast.LENGTH_LONG).show();
                return;
            }
            // 保存到公共临时目录
            saveTargetPackage( pkg);
//            Config.TARGET_PACKAGE = pkg;
            Toast.makeText(this, "✅ 任务已提交", Toast.LENGTH_SHORT).show();
        });


        getTest("come on");
//        TextView textView = findViewById(R.id.logTextView);
//        class MyThread extends Thread {
//            private Handler handler = new Handler(Looper.getMainLooper()); // 主线程的 Handler
//
//            @Override
//            public void run() {
//                while (true) {
//                    try {
//                        Thread.sleep(2000);
//                    } catch (Exception e) {
//                        e.printStackTrace();
//                    }
//                    handler.post(new Runnable() {
//                        @Override
//                        public void run() {
//                            // 获取 TextView 对象并更新文本
//                            textView.setText(encrypt("This is the updated text!"));
//
//                            // 定义一个 Runnable，在 1 秒后执行
//                            handler.postDelayed(new Runnable() {
//                                @Override
//                                public void run() {
//                                    // 1 秒后修改 TextView 的文本内容
////                                    textView.setText(decrypt(encrypt("This is the updated text after 1 seconds!")));
//                                }
//                            }, 1000);
//                        }
//                    });
//                }
//            }
//        }
//        new MyThread().start();

    }


    /**
     * AES加密, CBC, PKCS5Padding
     */
    private native String encrypt(String str);

    /**
     * AES解密, CBC, PKCS5Padding
     */
    private native String decrypt(String str);

    /**
     * 签名
     */
    private native String sign(String str);

    private static native String getTest(String str);

    private void saveTargetPackage(String pkg) {
        try {
            // 使用 su 执行重定向写入
            String cmd = "echo '" + pkg.replace("'", "'\\''") + "' > /data/local/tmp/xposed_target.txt";
            Process process = Runtime.getRuntime().exec(new String[]{"su", "-c", cmd});

            int exitCode = process.waitFor();
            if (exitCode == 0) {
                Toast.makeText(this, "✅ Saved to /data/local/tmp/", Toast.LENGTH_SHORT).show();
            } else {
                Toast.makeText(this, "❌ su command failed", Toast.LENGTH_SHORT).show();
            }
        } catch (Exception e) {
            e.printStackTrace();
            Toast.makeText(this, "Error: " + e.toString(), Toast.LENGTH_LONG).show();
        }
    }



}