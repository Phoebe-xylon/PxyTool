//
// youpk_android9.cpp
// Pure native DEX dumper for Android 9 (API 28)
// No Frida, no Java dependency
//

#include <jni.h>
#include <string>
#include <fstream>
#include <vector>
#include <sys/mman.h>
#include <unistd.h>
#include <android/log.h>
#include <sys/stat.h>
#include <cstring>
#include <cstdint>
#include <set>
#include <signal.h>
#include <setjmp.h>

#define LOG_TAG "YoupkDumper"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)


static sigjmp_buf g_jmp_buf;
static volatile bool g_segfault = false;

static void sigsegv_handler(int sig) {
    g_segfault = true;
    siglongjmp(g_jmp_buf, 1);
}

static bool safe_memcpy(void* dst, const void* src, size_t len) {
    if (!dst || !src || len == 0) return false;

    struct sigaction sa, old_sa;
    sa.sa_handler = sigsegv_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    sigaction(SIGSEGV, &sa, &old_sa);
    sigaction(SIGBUS, &sa, nullptr);

    g_segfault = false;
    if (sigsetjmp(g_jmp_buf, 1) == 0) {
        memcpy(dst, src, len);
    }

    // Restore old handlers
    sigaction(SIGSEGV, &old_sa, nullptr);
    sigaction(SIGBUS, nullptr, nullptr);

    return !g_segfault;
}

static bool create_directory(const std::string& path) {
    if (mkdir(path.c_str(), 0755) == 0) return true;
    return (errno == EEXIST);
}

static uint32_t adler32(const uint8_t* data, size_t len) {
    if (len == 0) return 1;
    uint32_t s1 = 1, s2 = 0;
    const uint32_t MOD_ADLER = 65521;
    for (size_t i = 0; i < len; ++i) {
        s1 = (s1 + data[i]) % MOD_ADLER;
        s2 = (s2 + s1) % MOD_ADLER;
    }
    return (s2 << 16) | s1;
}

static void fix_dex_checksum(uint8_t* dex, size_t len) {
    if (len < 40) return;
    memset(dex + 8, 0, 24);
    uint32_t chk = adler32(dex + 12, len - 12);
    *reinterpret_cast<uint32_t*>(dex + 8) = chk;
}

static void save_dex(const char* pkg_name, const char* name, const uint8_t* data, size_t size) {
    std::string dir = "/data/data/";
    dir += pkg_name;
    dir += "/dumped_dex/";
    create_directory(dir);

    std::string path = dir + name;
    std::ofstream ofs(path, std::ios::binary);
    if (ofs.is_open()) {
        ofs.write(reinterpret_cast<const char*>(data), size);
        ofs.close();
        LOGI("✅ Saved DEX: %s", path.c_str());
    } else {
        LOGE("❌ Failed to save DEX: %s", path.c_str());
    }
}

// Safe read with bounds check (no signal handler for simplicity on Android 9)
static bool safe_read(const void* addr, void* buf, size_t len) {
    if (!addr || len == 0) return false;
    // On Android, memcpy from unreadable addr may crash, but we assume caller checks perms
    try {
        memcpy(buf, addr, len);
        return true;
    } catch (...) {
        return false;
    }
    // Note: In production, add sigsetjmp/siglongjmp for true safety
}

// Verify DEX header and basic structure
static bool is_valid_dex_header(const uint8_t* p, size_t max_len) {
//    if (max_len < 70) return false;
//    if (p[0] != 'd' || p[1] != 'e' || p[2] != 'x' || p[3] != '\n') return false;
//    if (p[7] != 0) return false;
//
//    uint32_t file_size = *reinterpret_cast<const uint32_t*>(p + 0x20);
//    uint32_t header_size = *reinterpret_cast<const uint32_t*>(p + 0x24);
//    if (file_size < 70 || file_size > max_len || header_size != 0x70) return false;
//
//    // Verify string_ids_off etc. are within range
//    uint32_t string_ids_off = *reinterpret_cast<const uint32_t*>(p + 0x3C);
//    if (string_ids_off < 0x70 || string_ids_off >= file_size) return false;
//
//    return true;
    if (max_len < 0x70) return false;
    if (p[0] != 'd' || p[1] != 'e' || p[2] != 'x' || p[3] != '\n') return false;
    uint32_t file_size = *reinterpret_cast<const uint32_t*>(p + 0x20);
    uint32_t header_size = *reinterpret_cast<const uint32_t*>(p + 0x24);
    return (file_size >= 0x70 && file_size <= max_len && header_size == 0x70);

}

// Try to decrypt common simple XOR
static std::vector<uint8_t> try_decrypt(const uint8_t* p, size_t max_len) {
    auto try_key = [&](uint8_t key) -> std::vector<uint8_t> {
        std::vector<uint8_t> tmp(max_len);
        for (size_t i = 0; i < max_len; ++i) {
            tmp[i] = p[i] ^ key;
        }
        if (is_valid_dex_header(tmp.data(), max_len)) {
            uint32_t size = *reinterpret_cast<uint32_t*>(tmp.data() + 0x20);
            fix_dex_checksum(tmp.data(), size);
            tmp.resize(size);
            return tmp;
        }
        return {};
    };

    if (auto res = try_key(0); !res.empty()) return res;
    if (auto res = try_key(0xAA); !res.empty()) return res;
    if (auto res = try_key(0x55); !res.empty()) return res;
    return {};
}

// Main scanning logic for Android 9
static void scan_for_dex_in_region(uintptr_t start, uintptr_t end, const char* pkg_name, std::set<uintptr_t>& dumped) {


    size_t size = end - start;
    if (size < 4096 || size > 200 * 1024 * 1024) return;

    // Only scan readable regions that are not system libraries
    std::vector<uint8_t> buffer(size);
    if (!safe_memcpy(buffer.data(), reinterpret_cast<const void*>(start), size)) {
        LOGI("Skip unreadable region: 0x%x-0x%x", start, end);
        return;
    }

    const uint8_t* mem = buffer.data();
    for (size_t i = 0; i + 70 <= size; i += 4) {
        if (mem[i] == 'd' && mem[i+1] == 'e' && mem[i+2] == 'x' && mem[i+3] == '\n') {
            if (is_valid_dex_header(mem + i, size - i)) {
                uintptr_t dex_addr = start + i;
                if (dumped.count(dex_addr)) continue;
                dumped.insert(dex_addr);

                uint32_t dex_size = *reinterpret_cast<const uint32_t*>(mem + i + 0x20);
                if (dex_size == 0 || dex_size > size - i) dex_size = size - i;

                std::vector<uint8_t> dex_data(dex_size);
                memcpy(dex_data.data(), mem + i, dex_size);
                fix_dex_checksum(dex_data.data(), dex_size);

                char name[128];
                snprintf(name, sizeof(name), "art_dex_0x%lx.dex", dex_addr);
                save_dex(pkg_name, name, dex_data.data(), dex_size);
            }
        }
    }
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_XposeHook_Module_NativeDumper_dumpAllLoadedDexFromArt(
        JNIEnv *env, jclass clazz, jstring pkgName) {

    const char* pkg = env->GetStringUTFChars(pkgName, nullptr);
    LOGI("🔍 Starting Youpk-style DEX dump for Android 9 (pkg=%s)", pkg);

    std::set<uintptr_t> dumped_bases;

    FILE* fp = fopen("/proc/self/maps", "r");
    if (!fp) {
        LOGE("❌ Failed to open /proc/self/maps");
        env->ReleaseStringUTFChars(pkgName, pkg);
        return JNI_FALSE;
    }

    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        uintptr_t start, end;
        char perms[5], pathname[256];
        if (sscanf(line, "%lx-%lx %4s %*x %*x:%*x %*d %255s", &start, &end, perms, pathname) < 3) {
            continue;
        }

        // 必须可读
        if (perms[0] != 'r') continue;

        // 跳过危险区域
        if (strstr(pathname, "/system/") ||
            strstr(pathname, "/vendor/") ||
            strstr(pathname, "/apex/") ||
            strstr(pathname, "[stack]") ||
            strstr(pathname, "[vdso]")) {
            continue;
        }

        // ✅ 关键：包含 .vdex / .odex / .apk / 匿名区域
        if (strstr(pathname, ".vdex") ||
            strstr(pathname, ".odex") ||
            strstr(pathname, ".apk") ||
            strlen(pathname) == 0 ||
            strstr(pathname, "[anon:")) {
            LOGI("readable region: 0x%x-0x%x path:%s", start, end,pathname);
            scan_for_dex_in_region(start, end, pkg, dumped_bases);
        }
    }

    fclose(fp);
    env->ReleaseStringUTFChars(pkgName, pkg);
    LOGI("✅ Youpk-style DEX dump completed.");
    return JNI_TRUE;
}