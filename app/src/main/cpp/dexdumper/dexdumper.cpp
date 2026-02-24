//
// Created by pian on 2025/11/24.
// Enhanced with hluwa's logic from frida-dexdump
// SAFE VERSION: All memory accesses are guarded by signal-safe copy.
// MODIFIED 2025/11/25: Added native anonymous executable segment dumping (for unpacking native shells)
//

#include <jni.h>
#include <string>
#include <fstream>
#include <vector>
#include <sys/mman.h>
#include <unistd.h>
#include <android/log.h>
#include <sys/stat.h>
#include <cerrno>
#include <cstring>
#include <cstdint>
#include <setjmp.h>
#include <signal.h>

#define LOG_TAG "NativeDexDumper"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

static sigjmp_buf g_jmp_buf;
static volatile bool g_segfault_occurred = false;

static void segv_handler(int sig) {
    g_segfault_occurred = true;
    siglongjmp(g_jmp_buf, 1);
}

// 安全读取内存，防止 SIGSEGV/SIGBUS
static bool safe_read(const void* addr, void* buf, size_t len) {
    if (!addr || len == 0) return false;

    struct sigaction sa_old_segv, sa_old_bus;
    struct sigaction sa_new;
    sa_new.sa_handler = segv_handler;
    sigemptyset(&sa_new.sa_mask);
    sa_new.sa_flags = SA_RESTART;

    sigaction(SIGSEGV, &sa_new, &sa_old_segv);
    sigaction(SIGBUS, &sa_new, &sa_old_bus);

    g_segfault_occurred = false;
    bool success = false;
    if (sigsetjmp(g_jmp_buf, 1) == 0) {
        std::memcpy(buf, addr, len);
        success = true;
    }

    // Restore original handlers
    sigaction(SIGSEGV, &sa_old_segv, nullptr);
    sigaction(SIGBUS, &sa_old_bus, nullptr);

    return success && !g_segfault_occurred;
}

bool create_directory(const std::string& path) {
    if (mkdir(path.c_str(), 0755) == 0) return true;
    return (errno == EEXIST);
}

// 小端读取
static inline uint32_t read_u32_le(const uint8_t* p) {
    return *reinterpret_cast<const uint32_t*>(p);
}
static inline uint16_t read_u16_le(const uint8_t* p) {
    return *reinterpret_cast<const uint16_t*>(p);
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

// ========== DEX 验证逻辑（基于本地 buffer）==========

static bool verify_by_maps(const uint8_t* dex, const uint8_t* maps, size_t local_size) {
    uint32_t maps_offset_in_header = read_u32_le(dex + 0x34);
    uint32_t maps_size = read_u32_le(maps);
    if (maps_size < 2 || maps_size > 50) return false;

    const uint8_t* maps_items = maps + 4;
    for (uint32_t i = 0; i < maps_size; ++i) {
        const uint8_t* item = maps_items + i * 12;
        if (item + 12 > dex + local_size) break;
        uint16_t item_type = read_u16_le(item);
        if (item_type == 4096) {
            uint32_t map_offset = read_u32_le(item + 8);
            if (map_offset == maps_offset_in_header) {
                return true;
            }
        }
    }
    return false;
}

static const uint8_t* get_maps_address(const uint8_t* dex, size_t local_size) {
    uint32_t maps_offset = read_u32_le(dex + 0x34);
    if (maps_offset == 0 || maps_offset + 4 > local_size) return nullptr;
    return dex + maps_offset;
}

static const uint8_t* get_maps_end(const uint8_t* maps, size_t local_size) {
    uint32_t maps_size = read_u32_le(maps);
    if (maps_size < 2 || maps_size > 50) return nullptr;
    const uint8_t* end = maps + 4 + maps_size * 12;
    if (end > maps + local_size) return nullptr;
    return end;
}

static size_t get_dex_real_size(const uint8_t* dex, size_t local_size) {
    uint32_t file_size = read_u32_le(dex + 0x20);
    const uint8_t* maps = get_maps_address(dex, local_size);
    if (!maps) return file_size;

    const uint8_t* maps_end = get_maps_end(maps, local_size - (maps - dex));
    if (!maps_end) return file_size;

    size_t real_size = static_cast<size_t>(maps_end - dex);
    return (real_size > local_size) ? file_size : real_size;
}

static bool verify_dex_header(const uint8_t* dex, size_t local_size, bool enable_map_verify) {
    if (local_size < 70) return false;
    if (dex[0] != 'd' || dex[1] != 'e' || dex[2] != 'x' || dex[3] != '\n') return false;
    if (dex[7] != 0) return false;
    if (read_u32_le(dex + 0x3C) != 0x70) return false;

    if (enable_map_verify) {
        const uint8_t* maps = get_maps_address(dex, local_size);
        if (!maps) return false;
        size_t maps_local_size = local_size - (maps - dex);
        const uint8_t* maps_end = get_maps_end(maps, maps_local_size);
        if (!maps_end) return false;
        return verify_by_maps(dex, maps, local_size);
    }
    return true;
}

static bool verify_ids_off(const uint8_t* dex, size_t dex_size) {
    if (dex_size < 0x60) return false;
    uint32_t string_ids_off = read_u32_le(dex + 0x3C);
    uint32_t type_ids_off = read_u32_le(dex + 0x44);
    uint32_t proto_ids_off = read_u32_le(dex + 0x4C);
    uint32_t field_ids_off = read_u32_le(dex + 0x54);
    uint32_t method_ids_off = read_u32_le(dex + 0x5C);

    auto valid_off = [dex_size](uint32_t off) {
        return off >= 0x70 && off < dex_size;
    };

    return valid_off(string_ids_off) &&
           valid_off(type_ids_off) &&
           valid_off(proto_ids_off) &&
           valid_off(field_ids_off) &&
           valid_off(method_ids_off);
}

// ========== 解密逻辑 ==========

static std::vector<uint8_t> try_decrypt(const uint8_t* p, size_t max_len) {
    if (max_len < 70) return {};

    auto try_one = [&](uint8_t xor_key) -> std::vector<uint8_t> {
        std::vector<uint8_t> tmp(max_len);
        if (xor_key == 0) {
            memcpy(tmp.data(), p, max_len);
        } else {
            for (size_t i = 0; i < max_len; ++i) tmp[i] = p[i] ^ xor_key;
        }
        if (tmp[0] == 'd' && tmp[1] == 'e' && tmp[2] == 'x' && tmp[3] == '\n' && tmp[7] == 0) {
            uint32_t size = read_u32_le(tmp.data() + 32);
            if (size <= max_len && size >= 70) {
                fix_dex_checksum(tmp.data(), size);
                tmp.resize(size);
                return tmp;
            }
        }
        return {};
    };

    auto res = try_one(0);
    if (!res.empty()) return res;
    res = try_one(0xAA);
    if (!res.empty()) return res;
    res = try_one(0x55);
    return res;
}

// ========== 保存 DEX ==========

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

// ========== 保存 Native ==========

static void save_native(const char* pkg_name, const char* name, const uint8_t* data, size_t size) {
    std::string dir = "/data/data/";
    dir += pkg_name;
    dir += "/dumped_native/";
    create_directory(dir);

    std::string path = dir + name;
    std::ofstream ofs(path, std::ios::binary);
    if (ofs.is_open()) {
        ofs.write(reinterpret_cast<const char*>(data), size);
        ofs.close();
        LOGI("✅ Saved NATIVE: %s (size=%zu)", path.c_str(), size);
    } else {
        LOGE("❌ Failed to save NATIVE: %s", path.c_str());
    }
}

// ========== Native 识别 ==========

static bool looks_like_elf(const uint8_t* data, size_t size) {
    if (size < 4) return false;
    static const uint8_t elf_header[4] = {0x7F, 'E', 'L', 'F'};
    return memcmp(data, elf_header, 4) == 0;
}

static bool looks_like_arm64_prologue(const uint8_t* data, size_t size) {
    if (size < 4) return false;
    return (data[0] == 0xFD && data[1] == 0x7B && data[2] == 0xBF && data[3] == 0xA9);
}

static bool looks_like_thumb_prologue(const uint8_t* data, size_t size) {
    if (size < 2) return false;
    return (data[0] == 0xB5 && data[1] == 0x80);
}

// ========== 扫描逻辑 ==========

static void scan_memory_region_with_perms(
        uintptr_t start,
        uintptr_t end,
        const char* pkg_name,
        bool deep_scan,
        const char* perms,
        const char* region_path) {

    size_t region_size = end - start;
    if (region_size < 4096 || region_size > 200 * 1024 * 1024) {
        return;
    }

    // Skip dangerous regions
    if (region_path && (
            strstr(region_path, "[stack]") ||
            strstr(region_path, "[vdso]") ||
            strstr(region_path, "[vsyscall]") ||
            strstr(region_path, "linker") ||
            strstr(region_path, "libselinux") ||
            strstr(region_path, "libunwind"))) {
        LOGI("⏭️ Skipping dangerous region: 0x%x-0x%x (%s)", start, end, region_path);
        return;
    }

    // Safely copy entire region
    std::vector<uint8_t> local_copy(region_size);
    if (!safe_read(reinterpret_cast<const void*>(start), local_copy.data(), region_size)) {
        LOGE("❌ Failed to read memory region: 0x%x-0x%x (%s)", start, end, region_path);
        return;
    }

    const uint8_t* mem = local_copy.data();
    LOGI("to read memory region: 0x%x-0x%x (%s)", start, end, region_path);
    // === Step 1: DEX scanning (original logic) ===
    for (size_t off = 0; off + 70 <= region_size; off += 4) {
//        if (mem[off] == 'd' && mem[off+1] == 'e' && mem[off+2] == 'x' && mem[off+3] == '\n') {
            if (verify_dex_header(mem + off, region_size - off, false)) {
                LOGE("to save memory region: 0x%x-0x%x (%s)", start, end, region_path);
                size_t real_size = get_dex_real_size(mem + off, region_size - off);
                real_size = std::min(real_size, region_size - off);

                std::vector<uint8_t> dex = try_decrypt(mem + off, real_size);
                if (!dex.empty()) {
                    char name[128];
                    snprintf(name, sizeof(name), "dex_0x%x.dex", start + off);
                    save_dex(pkg_name, name, dex.data(), dex.size());
                }
            }
//        }
    }

    if (deep_scan) {
        for (size_t off = 0x3C; off + 4 <= region_size; ++off) {
            if (mem[off] == 0x70 && mem[off+1] == 0x00 && mem[off+2] == 0x00 && mem[off+3] == 0x00) {
                if (off < 0x3C) continue;
                size_t dex_off = off - 0x3C;
                if (dex_off + 70 > region_size) continue;
                if (mem[dex_off] == 'd' && mem[dex_off+1] == 'e') continue;

                if (verify_dex_header(mem + dex_off, region_size - dex_off, true)) {
                    size_t real_size = get_dex_real_size(mem + dex_off, region_size - dex_off);
                    if (real_size < 70 || real_size > region_size - dex_off) continue;
                    if (!verify_ids_off(mem + dex_off, real_size)) continue;

                    std::vector<uint8_t> dex = try_decrypt(mem + dex_off, real_size);
                    if (!dex.empty()) {
                        char name[128];
                        snprintf(name, sizeof(name), "deep_dex_0x%x.dex", start + dex_off);
                        save_dex(pkg_name, name, dex.data(), dex.size());
                    }
                }
            }
        }
    }

    // === Step 2: Dump anonymous executable segments as native code ===
    bool is_executable = (perms[2] == 'x');
    bool is_anonymous = (!region_path || region_path[0] == '[' || strlen(region_path) == 0);

    if (is_executable && is_anonymous) {
        const char* type = "bin";
        if (looks_like_elf(mem, region_size)) {
            type = "elf";
        } else if (looks_like_arm64_prologue(mem, region_size)) {
            type = "arm64";
        } else if (looks_like_thumb_prologue(mem, region_size)) {
            type = "thumb";
        }

        char name[128];
        snprintf(name, sizeof(name), "native_%s_0x%x.%s", type, start, type);
        save_native(pkg_name, name, mem, region_size);
    }
}

static std::string get_current_process_name() {
    char cmdline[256] = {0};
    FILE* f = fopen("/proc/self/cmdline", "r");
    if (f) {
        fread(cmdline, sizeof(char), sizeof(cmdline) - 1, f);
        fclose(f);
    }
    return std::string(cmdline);
}

// ========== JNI Entry ==========

extern "C" JNIEXPORT jboolean JNICALL
Java_com_XposeHook_Module_NativeDumper_dumpAllDexFromMemory(
        JNIEnv *env, jclass clazz, jstring pkgName, jboolean deepScan) {
    std::string current = get_current_process_name();
    const char* pkg = env->GetStringUTFChars(pkgName, nullptr);
    LOGI("Current process: %s", current.c_str());
    LOGI("Target package: %s", pkg);
    LOGI("🔍 Starting SAFE DEX + NATIVE dump (deepScan=%s)",
         (deepScan == JNI_TRUE) ? "true" : "false");

    FILE* fp = fopen("/proc/self/maps", "r");
    if (!fp) {
        LOGE("❌ Failed to open /proc/self/maps");
        env->ReleaseStringUTFChars(pkgName, pkg);
        return JNI_FALSE;
    }

    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        uintptr_t start, end;
        char perms[5] = {0};
        char pathname[256] = {0};

        int fields = sscanf(line, "%lx-%lx %4s %*x %*x:%*x %*d %255s",
                            &start, &end, perms, pathname);

        if (fields < 3) continue;
        if (perms[0] != 'r') continue; // must be readable

        // Skip system libraries but KEEP anonymous regions
        if (fields >= 4) {
            if (strstr(pathname, "/system/") ||
                strstr(pathname, "/apex/") ||
                strstr(pathname, "/vendor/") ||
                strstr(pathname, "/data/dalvik-cache/")) {
                continue;
            }
        }

        const char* path_ptr = (fields >= 4) ? pathname : "";
        scan_memory_region_with_perms(start, end, pkg, (deepScan == JNI_TRUE), perms, path_ptr);
    }

    fclose(fp);
    env->ReleaseStringUTFChars(pkgName, pkg);
    LOGI("✅ DEX + NATIVE dump completed.");
    return JNI_TRUE;
}