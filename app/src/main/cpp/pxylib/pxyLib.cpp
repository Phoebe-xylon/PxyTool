#include <jni.h>
#include <string>
#include "aes_utils.h"
#include "junk.h"
#include <android/log.h>
#include <assert.h>
#include <unistd.h>
#include <fstream>
#include <unistd.h>
#include <sys/types.h>
#include <fcntl.h>
#include <cstring>

#define NELEM(x) ((int) (sizeof(x)/sizeof(x[0])))

#define TAG "pxyLibJni" // 这个是自定义的LOG的标识
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG,TAG ,__VA_ARGS__) // 定义LOGD类型
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,TAG ,__VA_ARGS__) // 定义LOGI类型
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN,TAG ,__VA_ARGS__) // 定义LOGW类型
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR,TAG ,__VA_ARGS__) // 定义LOGE类型
#define LOGF(...) __android_log_print(ANDROID_LOG_FATAL,TAG ,__VA_ARGS__) // 定义LOGF类型



jbyteArray getJByteArray(JNIEnv *env, const char *src) {

    jsize length = static_cast<jsize>(strlen(src));
    jbyteArray byteArray = env->NewByteArray(length);
    jbyte *srcBytes = (jbyte *) src;
    env->SetByteArrayRegion(byteArray, 0, length, srcBytes);
    return byteArray;
}


jstring getJString(JNIEnv *env, const char *src) {
    jclass stringClazz = env->FindClass("java/lang/String");
    jmethodID methodID = env->GetMethodID(stringClazz, "<init>", "([BLjava/lang/String;)V");
    jstring encoding = env->NewStringUTF("utf-8");

    jsize length = static_cast<jsize>(strlen(src));
    jbyteArray bytes = env->NewByteArray(length);
    env->SetByteArrayRegion(bytes, 0, length, (jbyte *) src);
    jstring resultString = (jstring) env->NewObject(stringClazz, methodID, bytes, encoding);

    env->DeleteLocalRef(stringClazz);
    env->DeleteLocalRef(encoding);
    env->DeleteLocalRef(bytes);

    return resultString;
}

bool function_check_tracerPID() {
    bool b = false ;
    int pid = getpid();
    std::string file_name = "/proc/pid/status";
    std::string line;
    file_name.replace(file_name.find("pid"), 3, std::to_string(pid));
    LOGE("replace file name => %s", file_name.c_str());
    std::ifstream myfile(file_name, std::ios::in);
    if (myfile.is_open()) {
        while (getline(myfile, line)) {
            size_t TracerPid_pos = line.find("TracerPid");
            if (TracerPid_pos == 0) {
                line = line.substr(line.find(":") + 1);
                LOGE("file line => %s", line.c_str());
                if (std::stoi(line.c_str()) != 0) {
                    LOGE("trace pid => %s, i want to exit.", line.c_str());
                    b = true ;
//                    kill(pid, 9);
                    break;
                }
            }
        }
        myfile.close();
    }
    return b ;
}


bool system_getproperty_check() {
    char man[256], mod[156];
    /* A length 0 value indicates that the property is not defined */
    int lman = __system_property_get("ro.product.manufacturer", man);
    int lmod = __system_property_get("ro.product.model", mod);
    int len = lman + lmod;
    char *pname = NULL;
    if (len > 0) {
        pname = static_cast<char *>(malloc(len + 2));
        snprintf(pname, len + 2, "%s/%s", lman > 0 ? man : "", lmod > 0 ? mod : "");
    }

    bool b = false;
    if(strstr(pname,"Xiaomi"))b=true;
    LOGE("[device]: [%s] result is => %d\n", pname ? pname : "N/A",b);
    return b;
}


extern "C"
JNIEXPORT jbyteArray JNICALL
Java_com_XposeHook_Module_NativeDumper_readMemory(JNIEnv *env, jclass clazz, jint pid, jlong address, jint size) {
    if (size <= 0 || size > 1024 * 1024 * 200) { // max 200MB
        return nullptr;
    }

    std::string mem_path = "/proc/" + std::to_string(pid) + "/mem";
    int fd = open(mem_path.c_str(), O_RDONLY);
    if (fd == -1) {
        return nullptr;
    }

    if (lseek64(fd, (off64_t)address, SEEK_SET) == -1) {
        close(fd);
        return nullptr;
    }

    jbyteArray result = env->NewByteArray(size);
    if (result == nullptr) {
        close(fd);
        return nullptr;
    }

    jbyte *buffer = env->GetByteArrayElements(result, nullptr);
    if (buffer == nullptr) {
        close(fd);
        return nullptr;
    }

    ssize_t bytesRead = read(fd, buffer, size);
    close(fd);

    if (bytesRead != size) {
        env->ReleaseByteArrayElements(result, buffer, JNI_ABORT);
        return nullptr;
    }

    env->ReleaseByteArrayElements(result, buffer, 0);
    return result;
}

extern "C"
JNIEXPORT jstring JNICALL
method01(JNIEnv *env, jclass clazz, jstring str_) {
    if (str_ == nullptr) return nullptr;

    const char *str = env->GetStringUTFChars(str_, JNI_FALSE);
    char *result = AES_128_CBC_PKCS5_Encrypt(str);

    env->ReleaseStringUTFChars(str_, str);

    jstring jResult = getJString(env, result);
    free(result);

    return jResult;
}





JNIEXPORT jstring JNICALL
method02(JNIEnv *env, jclass clazz, jstring str_) {
        if (str_ == nullptr) return nullptr;

        const char *str = env->GetStringUTFChars(str_, JNI_FALSE);
        char *result = AES_128_CBC_PKCS5_Decrypt(str);

        env->ReleaseStringUTFChars(str_, str);

        jstring jResult = getJString(env, result);
        free(result);

        return jResult;
}

extern "C"
JNIEXPORT jstring JNICALL
method03(JNIEnv *env, jclass clazz, jstring str_) {
    if (str_ == nullptr) return nullptr;

    const char *str = env->GetStringUTFChars(str_, JNI_FALSE);

    //获取设备指纹
    jclass buildClazz = env->FindClass("android/os/Build");
    jfieldID FINGERPRINT = env->GetStaticFieldID(buildClazz,"FINGERPRINT","Ljava/lang/String;");
    jstring  fingerprint = static_cast<jstring>(env->GetStaticObjectField(buildClazz,FINGERPRINT));

    //获取指纹字符串
    const char *fingerprintChars = env->GetStringUTFChars(fingerprint, JNI_FALSE);

    //环境检测
    const char *sign = "REAL";
    if(function_check_tracerPID()||system_getproperty_check()||strstr(fingerprintChars,"aosp")){
        sign = "FAKE\0";
        exit(0);
    }

    //检测结果处理
    char *result = (char *)malloc(strlen(str) + strlen(sign) + 1); // 分配内存
    strcpy(result, str);
    strcat(result, sign);
   LOGI("before entering aes =>%s",result);

    //计算md5
    jstring  jstr = getJString(env,str);
    jclass md = env->FindClass("java/security/MessageDigest");
    jmethodID md_m= env->GetStaticMethodID(md,"getInstance", "(Ljava/lang/String;)Ljava/security/MessageDigest;");
    jobject md5 = env->CallStaticObjectMethod(md,md_m,getJString(env,"MD5"));
    jmethodID md5_m = env->GetMethodID(md,"digest", "([B)[B");
    jclass jstr_clazz = env->FindClass("java/lang/String");
    jmethodID jstr_bytem = env->GetMethodID(jstr_clazz,"getBytes", "()[B");
    jbyteArray jstr_byte = static_cast<jbyteArray>(env->CallObjectMethod(jstr, jstr_bytem));
    jbyteArray jmd5_result = static_cast<jbyteArray>(env->CallObjectMethod(md5, md5_m, jstr_byte));

    // 处理 md5 结果
    jbyte *md5c = env->GetByteArrayElements(jmd5_result, JNI_FALSE);
    char md5_cha[33];
    for(int i=0;i<16;++i){
        sprintf(&md5_cha[2*i],"%02x",(unsigned  int)md5c[i]);
    }
    // 获取md5结果的长度
    jsize md5Length =strlen(md5_cha);

    char *encryptedResult = AES_128_CBC_PKCS5_Encrypt(result);
    __android_log_print(ANDROID_LOG_INFO,"sign","after aes =>%s",encryptedResult);

    // 连接MD5结果到encryptedResult
    encryptedResult = (char *)realloc(encryptedResult, strlen(encryptedResult) + md5Length + 1); // 分配足够空间
    strncat(encryptedResult, md5_cha,md5Length);
//    encryptedResult[encryptedResultLen + md5Length] = '\0'; // 确保字符串以'\0'结尾
    __android_log_print(ANDROID_LOG_INFO,"sign","after aes and md5 =>%s",encryptedResult);

    //清理
    env->ReleaseStringUTFChars(str_, str);
    env->ReleaseStringUTFChars(fingerprint,fingerprintChars);
    env->ReleaseByteArrayElements(jmd5_result,md5c,JNI_ABORT);
    free(result);

    jstring jResult = getJString(env, encryptedResult);
    free(encryptedResult);
    return jResult;
}




extern "C"
JNIEXPORT jstring JNICALL
Java_com_XposeHook_MainActivity_getTest(JNIEnv *env, jclass clazz, jstring str) {
    __android_log_print(ANDROID_LOG_INFO,"pxyLib","from pxyLib getTest");
    return str;
}
static  JNINativeMethod  method_table[] = {
        {"encrypt","(Ljava/lang/String;)Ljava/lang/String;",(void *)method01},
        {"decrypt","(Ljava/lang/String;)Ljava/lang/String;",(void *)method02},
        {"sign","(Ljava/lang/String;)Ljava/lang/String;",(void *)method03},
//        {"onCreate","(Landroid/os/Bundle;)V",(void *)method04},
};

static int registerMethods(JNIEnv *env, const char *className, JNINativeMethod *gMethods, int numMethods){
    jclass clazz = env->FindClass(className);
    if (clazz == nullptr){
        return JNI_FALSE;
    }
    if (env->RegisterNatives(clazz,gMethods,numMethods)<0){
        return JNI_FALSE;
    }
    return JNI_TRUE;
}

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved){
    _JUNK_FUN_0;
    JNIEnv  *env= nullptr;
    if (vm->GetEnv((void **)&env,JNI_VERSION_1_6)!=JNI_OK){
        return JNI_ERR;
    }
    assert(env!= nullptr);

    if (!registerMethods(env,"com/XposeHook/MainActivity",method_table,NELEM(method_table))){
        return JNI_ERR;
    }
    return JNI_VERSION_1_6;

}
