package com.XposeHook.Module;

public class NativeDumper {
    static {
        System.loadLibrary("pxylib");
        System.loadLibrary("dexdumper");
        System.loadLibrary("yourdumper");

    }

    /**
     * 从指定虚拟地址读取内存
     * @param address 虚拟地址（如 0x7c58f64000）
     * @param size    要读取的字节数
     * @return        字节数组，失败返回 null
     */
    public static native byte[] readMemory(int pid, long address, int size);
    public static native boolean dumpAllDexFromMemory(String packageName,boolean deepScan);

    public static native boolean dumpAllLoadedDexFromArt(String packageName);
}
