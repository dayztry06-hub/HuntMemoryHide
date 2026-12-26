// SPDX-License-Identifier: GPL-2.0
/*
 * OverlayCanary v4 — Native probes (libtersafe/libanogs equivalents)
 *
 * Bypasses every Java-level hook by using raw ARM64 svc #0 syscalls directly
 * into the kernel. libc PLT/GOT hooks don't affect us. Mimics ACE's own
 * libtersafe.so / libanogs.so techniques.
 *
 * Probes implemented:
 *   N1  raw_faccessat() for 20+ root paths (APatch/KSU/Magisk/su)
 *   N2  raw PATH enumeration + /su check in each dir
 *   N3  raw openat+read on /proc/self/maps (bypass libc) for tamper libs
 *   N4  JNI PackageManager.getInstalledPackages called from C++
 *       (verifies HMA filters at Binder regardless of caller language)
 *   N5  JNI MediaDrm.getPropertyByteArray("deviceUniqueId") read
 *       (Widevine TEE anchor; detects if attestation forgery broke it)
 *   N6  ClassLoader chain depth via JNI reflection (ART ClassLinker proxy)
 *   N7  (v6) dl_iterate_phdr generic module-anomaly scan — name-agnostic
 *       counterpart to N3; flags ANY unexpected mapped object, not just
 *       ones already on the hardcoded token list
 *   N8  (v6) self-tamper: TracerPid read + inline-hook self-baseline on a
 *       few commonly-hooked libc symbols — is OverlayCanary ITSELF being
 *       watched or patched, as opposed to N1-N7's "can an ACE see our
 *       hidden apps"
 *
 * Author: dayztry
 */

#include <jni.h>
#include <android/log.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <link.h>
#include <vector>
#include <string>
#include <dlfcn.h>

#define LOG_TAG "NativeProbeV4"
#define ALOGI(...) __android_log_print(ANDROID_LOG_INFO,  LOG_TAG, __VA_ARGS__)
#define ALOGW(...) __android_log_print(ANDROID_LOG_WARN,  LOG_TAG, __VA_ARGS__)

/* =============== Raw ARM64 syscalls (bypass libc) =============== */

#define __NR_faccessat   48
#define __NR_openat      56
#define __NR_close       57
#define __NR_read        63

#define AT_FDCWD         (-100)
#define F_OK             0
#define O_RDONLY         0

static inline long raw_syscall1(long nr, long a0) {
    register long x8 asm("x8") = nr;
    register long x0 asm("x0") = a0;
    asm volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory", "cc");
    return x0;
}

static inline long raw_syscall3(long nr, long a0, long a1, long a2) {
    register long x8 asm("x8") = nr;
    register long x0 asm("x0") = a0;
    register long x1 asm("x1") = a1;
    register long x2 asm("x2") = a2;
    asm volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory", "cc");
    return x0;
}

static inline long raw_syscall4(long nr, long a0, long a1, long a2, long a3) {
    register long x8 asm("x8") = nr;
    register long x0 asm("x0") = a0;
    register long x1 asm("x1") = a1;
    register long x2 asm("x2") = a2;
    register long x3 asm("x3") = a3;
    asm volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory", "cc");
    return x0;
}

static inline long raw_faccessat(int dirfd, const char *path, int mode, int flags) {
    return raw_syscall4(__NR_faccessat, (long)dirfd, (long)path, (long)mode, (long)flags);
}

static inline long raw_openat(int dirfd, const char *path, int flags, int mode) {
    return raw_syscall4(__NR_openat, (long)dirfd, (long)path, (long)flags, (long)mode);
}

static inline long raw_read(int fd, void *buf, long count) {
    return raw_syscall3(__NR_read, (long)fd, (long)buf, count);
}

static inline long raw_close(int fd) {
    return raw_syscall1(__NR_close, (long)fd);
}

/* =============== Logger callback into Java V3Logger =============== */

static jmethodID g_mid_line = nullptr;
static jmethodID g_mid_leak = nullptr;
static jmethodID g_mid_pass = nullptr;

static void log_line(JNIEnv *env, jobject logger, const char *msg) {
    jstring js = env->NewStringUTF(msg);
    env->CallVoidMethod(logger, g_mid_line, js);
    env->DeleteLocalRef(js);
}
static void log_leak(JNIEnv *env, jobject logger, const char *msg) {
    jstring js = env->NewStringUTF(msg);
    env->CallVoidMethod(logger, g_mid_leak, js);
    env->DeleteLocalRef(js);
}
static void log_pass(JNIEnv *env, jobject logger, const char *msg) {
    jstring js = env->NewStringUTF(msg);
    env->CallVoidMethod(logger, g_mid_pass, js);
    env->DeleteLocalRef(js);
}

static bool cache_logger_methods(JNIEnv *env, jobject logger) {
    // Always re-resolve against the ACTUAL class of the object passed this
    // call. Do not short-circuit on "already resolved once" — a jmethodID
    // from GetMethodID(cls, ...) is only well-defined for cls or a subtype
    // of it (JNI spec). v4's runAllNative and v6's runNativeV6 pass two
    // DIFFERENT, unrelated anonymous classes (AttackProbeV3.V3Logger's own
    // 3-method shape vs AttackProbeV6.V6Logger's wider 7-method shape).
    // Caching once-ever and reusing across those two meant a methodID
    // resolved as "line" on one class's vtable got CallVoidMethod'd against
    // an instance of the other class, where that same vtable/imt slot
    // resolves to a different method — observed in practice as line()
    // calls landing as leak(), and leak() calls landing as info(). Re-
    // resolving costs a few cheap JNI lookups per probe battery (this is
    // user-triggered, not a hot loop), and that's the whole fix.
    jclass cls = env->GetObjectClass(logger);
    g_mid_line = env->GetMethodID(cls, "line", "(Ljava/lang/String;)V");
    g_mid_leak = env->GetMethodID(cls, "leak", "(Ljava/lang/String;)V");
    g_mid_pass = env->GetMethodID(cls, "pass", "(Ljava/lang/String;)V");
    env->DeleteLocalRef(cls);
    return g_mid_line && g_mid_leak && g_mid_pass;
}

/* =============== Probe N1: root path scan via raw faccessat =============== */

static const char *kRootPaths[] = {
    "/data/adb/ksu",
    "/data/adb/ap",
    "/data/adb/apatch",
    "/data/adb/magisk",
    "/data/adb/modules",
    "/data/adb/post-fs-data.d",
    "/data/adb/service.d",
    "/data/adb/ksud",
    "/data/adb/apd",
    "/data/adb/ap/bin",
    "/data/adb/ap/bin/apd",
    "/data/adb/ap/bin/magiskpolicy",
    "/data/adb/kpms",
    "/sbin/su",
    "/system/bin/su",
    "/system/xbin/su",
    "/system/bin/.ext/.su",
    "/system/sd/xbin/su",
    "/system/xbin/daemonsu",
    "/data/local/xbin/su",
    "/data/local/bin/su",
    "/su/bin/su",
    "/su/xbin/su",
    nullptr
};

static void probe_root_paths(JNIEnv *env, jobject logger) {
    char buf[512];
    int hit_count = 0;
    char hits[4096];
    hits[0] = 0;
    for (int i = 0; kRootPaths[i]; i++) {
        long r = raw_faccessat(AT_FDCWD, kRootPaths[i], F_OK, 0);
        if (r == 0) {
            hit_count++;
            size_t rem = sizeof(hits) - strlen(hits) - 1;
            if (rem > strlen(kRootPaths[i]) + 2) {
                if (hits[0]) strncat(hits, ", ", rem);
                strncat(hits, kRootPaths[i], rem);
            }
        }
    }
    if (hit_count == 0) {
        log_pass(env, logger, "[native] raw_faccessat root paths — none exist (APatch stealth working)");
    } else {
        snprintf(buf, sizeof(buf), "[native] raw_faccessat root paths visible (%d) → %s", hit_count, hits);
        log_leak(env, logger, buf);
    }
}

/* =============== Probe N2: PATH + /su check via raw syscall =============== */

static void probe_path_su(JNIEnv *env, jobject logger) {
    const char *path = getenv("PATH");
    if (!path) {
        log_line(env, logger, "  [native] PATH env unset");
        return;
    }
    char path_copy[1024];
    strncpy(path_copy, path, sizeof(path_copy) - 1);
    path_copy[sizeof(path_copy) - 1] = 0;

    char buf[1024];
    int hit_count = 0;
    char hits[1024]; hits[0] = 0;

    char *saveptr = nullptr;
    for (char *tok = strtok_r(path_copy, ":", &saveptr); tok; tok = strtok_r(nullptr, ":", &saveptr)) {
        char candidate[512];
        snprintf(candidate, sizeof(candidate), "%s/su", tok);
        long r = raw_faccessat(AT_FDCWD, candidate, F_OK, 0);
        if (r == 0) {
            hit_count++;
            size_t rem = sizeof(hits) - strlen(hits) - 1;
            if (hits[0]) strncat(hits, ", ", rem);
            strncat(hits, candidate, rem);
        }
    }

    if (hit_count == 0) {
        snprintf(buf, sizeof(buf), "[native] $PATH su scan — not found in any PATH dir");
        log_pass(env, logger, buf);
    } else {
        snprintf(buf, sizeof(buf), "[native] $PATH su scan (%d) → %s", hit_count, hits);
        log_leak(env, logger, buf);
    }
}

/* =============== Probe N3: raw openat+read on /proc/self/maps =============== */

static const char *kMapTokens[] = {
    "libshadowhook", "libdobby", "libwhale", "libsubstrate",
    "libxposed", "liblspd", "libfrida", "libgum", "libriru",
    "lsposed", "/data/adb/", nullptr
};

static void probe_self_maps_native(JNIEnv *env, jobject logger) {
    long fd = raw_openat(AT_FDCWD, "/proc/self/maps", O_RDONLY, 0);
    if (fd < 0) {
        log_line(env, logger, "  [native] /proc/self/maps raw openat failed (unusual)");
        return;
    }
    char buf[4096];
    char hits[1024]; hits[0] = 0;
    int hit_count = 0;
    long n;
    char leftover[4096]; leftover[0] = 0;
    int leftover_len = 0;

    while ((n = raw_read((int)fd, buf, sizeof(buf) - 1)) > 0) {
        buf[n] = 0;
        // Walk line by line, prepending leftover
        char *line_start = buf;
        for (long i = 0; i < n; i++) {
            if (buf[i] == '\n') {
                buf[i] = 0;
                // Check this line for tokens
                for (int j = 0; kMapTokens[j]; j++) {
                    if (strstr(line_start, kMapTokens[j])) {
                        if (strstr(hits, kMapTokens[j]) == nullptr) {
                            size_t rem = sizeof(hits) - strlen(hits) - 1;
                            if (hits[0]) strncat(hits, ", ", rem);
                            strncat(hits, kMapTokens[j], rem);
                            hit_count++;
                        }
                    }
                }
                line_start = buf + i + 1;
            }
        }
        (void)leftover; (void)leftover_len;  // simple scan; don't worry about mid-line splits
    }
    raw_close((int)fd);

    char msg[2048];
    if (hit_count == 0) {
        snprintf(msg, sizeof(msg), "[native] raw read /proc/self/maps — no tamper-lib tokens");
        log_pass(env, logger, msg);
    } else {
        snprintf(msg, sizeof(msg), "[native] raw read /proc/self/maps → %s", hits);
        log_leak(env, logger, msg);
    }
}

/* =============== Probe N4: PackageManager from JNI =============== *
 *
 * Equivalent to ACE calling PackageManager.getInstalledPackages from
 * C++ via CallObjectMethod — Java hooks that intercept at the Java API
 * layer get bypassed. HMA's PMS Binder-level filter should still catch
 * this because it filters at the AIDL layer, before the result crosses
 * back to any process (Java or native).
 */

static const char *kTargets[] = {
    "com.yervant.huntmem",
    "com.yervant.huntmemhide",
    "com.gtm.vpointer",
    "me.weishu.exp",
    "org.lsposed.manager",
    "me.bmax.apatch",
    nullptr
};

static void probe_native_pm_enum(JNIEnv *env, jobject logger, jobject context) {
    jclass clsCtx = env->GetObjectClass(context);
    jmethodID midGetPM = env->GetMethodID(clsCtx, "getPackageManager",
                                          "()Landroid/content/pm/PackageManager;");
    jobject pm = env->CallObjectMethod(context, midGetPM);
    env->DeleteLocalRef(clsCtx);
    if (!pm) { log_line(env, logger, "  [native] getPackageManager returned null"); return; }

    jclass clsPM = env->GetObjectClass(pm);
    jmethodID midGetInstalled = env->GetMethodID(clsPM, "getInstalledPackages",
                                                  "(I)Ljava/util/List;");
    jobject list = env->CallObjectMethod(pm, midGetInstalled, 0);
    env->DeleteLocalRef(clsPM);
    if (!list) { log_line(env, logger, "  [native] getInstalledPackages returned null"); return; }

    jclass clsList = env->GetObjectClass(list);
    jmethodID midSize = env->GetMethodID(clsList, "size", "()I");
    jmethodID midGet = env->GetMethodID(clsList, "get", "(I)Ljava/lang/Object;");
    jint n = env->CallIntMethod(list, midSize);
    env->DeleteLocalRef(clsList);

    jclass clsPI = env->FindClass("android/content/pm/PackageInfo");
    jfieldID fidPkgName = env->GetFieldID(clsPI, "packageName", "Ljava/lang/String;");

    char hits[1024]; hits[0] = 0;
    int hit_count = 0;

    for (jint i = 0; i < n; i++) {
        jobject pi = env->CallObjectMethod(list, midGet, i);
        jstring pkgName = (jstring) env->GetObjectField(pi, fidPkgName);
        if (pkgName) {
            const char *pkg = env->GetStringUTFChars(pkgName, nullptr);
            if (pkg) {
                for (int t = 0; kTargets[t]; t++) {
                    if (strcmp(pkg, kTargets[t]) == 0) {
                        hit_count++;
                        size_t rem = sizeof(hits) - strlen(hits) - 1;
                        if (hits[0]) strncat(hits, ", ", rem);
                        strncat(hits, pkg, rem);
                    }
                }
                env->ReleaseStringUTFChars(pkgName, pkg);
            }
            env->DeleteLocalRef(pkgName);
        }
        env->DeleteLocalRef(pi);
    }
    env->DeleteLocalRef(list);
    env->DeleteLocalRef(pm);
    env->DeleteLocalRef(clsPI);

    char msg[2048];
    if (hit_count == 0) {
        snprintf(msg, sizeof(msg), "[native] JNI PackageManager.getInstalledPackages(%d) → no target hits (HMA Binder filter holds)", n);
        log_pass(env, logger, msg);
    } else {
        snprintf(msg, sizeof(msg), "[native] JNI PackageManager.getInstalledPackages(%d) → LEAKS: %s", n, hits);
        log_leak(env, logger, msg);
    }
}

/* =============== Probe N5: Widevine deviceUniqueId via JNI MediaDrm =============== */

static void probe_widevine_device_id(JNIEnv *env, jobject logger) {
    jclass clsUuid = env->FindClass("java/util/UUID");
    jmethodID ctor = env->GetMethodID(clsUuid, "<init>", "(JJ)V");
    // Widevine UUID: EDEF8BA9-79D6-4ACE-A3C8-27DCD51D21ED
    jobject widevine = env->NewObject(clsUuid, ctor,
                                      (jlong)0xEDEF8BA979D64ACELL,
                                      (jlong)0xA3C827DCD51D21EDLL);
    env->DeleteLocalRef(clsUuid);

    jclass clsMD = env->FindClass("android/media/MediaDrm");
    if (!clsMD) {
        log_line(env, logger, "  [native] MediaDrm class not found");
        env->DeleteLocalRef(widevine);
        return;
    }
    jmethodID mdCtor = env->GetMethodID(clsMD, "<init>", "(Ljava/util/UUID;)V");
    jobject md = env->NewObject(clsMD, mdCtor, widevine);
    env->DeleteLocalRef(widevine);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        log_line(env, logger, "  [native] MediaDrm(Widevine UUID) threw — device not Widevine-equipped?");
        env->DeleteLocalRef(clsMD);
        return;
    }

    jmethodID midGetProp = env->GetMethodID(clsMD, "getPropertyByteArray", "(Ljava/lang/String;)[B");
    jstring propName = env->NewStringUTF("deviceUniqueId");
    jbyteArray arr = (jbyteArray) env->CallObjectMethod(md, midGetProp, propName);
    env->DeleteLocalRef(propName);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        log_line(env, logger, "  [native] MediaDrm.getPropertyByteArray(deviceUniqueId) threw");
        env->DeleteLocalRef(md);
        env->DeleteLocalRef(clsMD);
        return;
    }
    if (!arr) {
        log_line(env, logger, "  [native] MediaDrm deviceUniqueId returned null");
        env->DeleteLocalRef(md);
        env->DeleteLocalRef(clsMD);
        return;
    }

    jsize len = env->GetArrayLength(arr);
    jbyte *bytes = env->GetByteArrayElements(arr, nullptr);
    char hex[64]; hex[0] = 0;
    for (int i = 0; i < len && i < 8; i++) {
        char h[4]; snprintf(h, sizeof(h), "%02x", (unsigned char)bytes[i]);
        strncat(hex, h, sizeof(hex) - strlen(hex) - 1);
    }
    env->ReleaseByteArrayElements(arr, bytes, JNI_ABORT);

    char msg[256];
    snprintf(msg, sizeof(msg), "[native] Widevine deviceUniqueId (%d bytes) first 8: %s%s",
             (int)len, hex, len > 8 ? "..." : "");
    log_line(env, logger, msg);
    // No LEAK/PASS verdict — it's for diagnostic comparison. If this changes
    // between app sessions, attestation forgery is rotating. If it's absent
    // on a Widevine-equipped device, TEESimulator broke the HAL path.

    env->DeleteLocalRef(arr);
    env->DeleteLocalRef(md);
    env->DeleteLocalRef(clsMD);
}

/* =============== Probe N6: ClassLoader chain depth via JNI reflection =============== *
 *
 * Simpler proxy for traversing ART's class_loaders_ linked list. Walks
 * the ClassLoader parent chain from this native .so's loader. Clean app:
 * 2-3. LSPosed in-process: 10+. Avoids touching ART internals (per-ABI
 * fragile) while catching the same signal.
 */
static void probe_classloader_chain(JNIEnv *env, jobject logger, jobject thisObj) {
    jclass clsObj = env->GetObjectClass(thisObj);
    jclass clsClass = env->FindClass("java/lang/Class");
    jmethodID midGetCL = env->GetMethodID(clsClass, "getClassLoader", "()Ljava/lang/ClassLoader;");
    jobject cl = env->CallObjectMethod(clsObj, midGetCL);
    env->DeleteLocalRef(clsObj);

    jclass clsCL = env->FindClass("java/lang/ClassLoader");
    jmethodID midGetParent = env->GetMethodID(clsCL, "getParent", "()Ljava/lang/ClassLoader;");

    int depth = 0;
    while (cl && depth < 20) {
        depth++;
        jobject next = env->CallObjectMethod(cl, midGetParent);
        env->DeleteLocalRef(cl);
        cl = next;
    }
    env->DeleteLocalRef(clsCL);
    env->DeleteLocalRef(clsClass);

    char msg[128];
    if (depth <= 4) {
        snprintf(msg, sizeof(msg), "[native] ClassLoader chain depth=%d (clean, no Xposed in-process)", depth);
        log_pass(env, logger, msg);
    } else if (depth <= 8) {
        snprintf(msg, sizeof(msg), "  [native] ClassLoader chain depth=%d — moderate, check Xposed scope", depth);
        log_line(env, logger, msg);
    } else {
        snprintf(msg, sizeof(msg), "[native] ClassLoader chain depth=%d → LSPosed loaded in-process", depth);
        log_leak(env, logger, msg);
    }
}

/* =============== Probe N7 (v6): generic dl_iterate_phdr module-anomaly scan =============== *
 *
 * Lists every ELF object mapped into THIS process and flags any whose path
 * isn't on a small stock-Bionic/ART/NDK allowlist. This is the generic,
 * name-agnostic counterpart to N3's hardcoded token scan: it catches an
 * injected library we've never heard of, not just ones we already have a
 * name for.
 *
 * Scope honesty, read before trusting a PASS here: HuntMemoryHide hooks
 * ONLY system_server and explicitly never injects into this (or any game)
 * process — confirmed by reading its HideModule.java, which bails out
 * unless lp.packageName.equals("android"). So this probe structurally
 * CANNOT see HuntMemoryHide; that's its own design, not a gap in this scan.
 * This probe is for catching something that DOES inject into app
 * processes instead: a Frida gadget, a Riru/Zygisk module scoped wider
 * than "android", an LSPosed scope misconfiguration, a cheat's own
 * injected .so, etc.
 */

/*
 * OS-governed roots: anything the dynamic linker maps from in here is part
 * of the platform image, the APEX/Mainline module system, or this process's
 * own first-party code — on a stock, un-rooted, un-injected process this is
 * where EVERY mapped object lives. This had to be widened considerably
 * after real Android 16 on-device data (Y700 Gen 3) showed 45/382 mapped
 * objects flagged on the first pass, nearly all of them legitimate APEX
 * modules (i18n, statsd, adbd, ART's own dalvik-cache .oat files) that a
 * short per-library substring list never anticipated — APEX ships dozens
 * of independently-updatable modules and enumerating each .so by name is a
 * losing game against the next OS update. Allowlisting by root directory
 * instead is both more correct and durable across updates.
 */
static const char *kAllowlistRoots[] = {
    "/apex/",                 // every Mainline/APEX module (art, i18n, statsd, adbd, runtime, ...)
    "/system/",                // base platform image
    "/system_ext/",
    "/vendor/",
    "/product/",
    "/data/misc/apexdata/",    // ART's dalvik-cache .oat/.odex compiled from APEX boot jars
    "/data/app/",              // installd/PackageManager-staged APKs and their own compiled
                               // odex/vdex/art artifacts (e.g. our own base.odex under
                               // /data/app/~~<hash>/<pkg>-<hash>/oat/<abi>/base.odex) — this
                               // tree is written only by the system install process, not by
                               // an app itself, so it's OS-governed the same way /system or
                               // /vendor is, not a place an attacker can simply drop a file.
                               // A foreign package's injected .so would still have to be
                               // actually mapped into THIS process to show up here at all,
                               // and the realistic injection paths (anon/memfd, /data/data,
                               // /data/local/tmp, /sdcard) are covered by the suspicious-root
                               // check below, which runs BEFORE this allowlist.
    nullptr
};

/* Exact (not prefix) matches for linker/pseudo-entries that dl_iterate_phdr
 * reports with a real but non-path dlpi_name. */
static const char *kAllowlistExact[] = {
    "linker64", "linker", "[vdso]",
    nullptr
};

/*
 * Roots an app process has no legitimate reason to dlopen an ELF object
 * from. This is the actual "something got injected" signal — a dropped
 * .so, a Frida gadget, a module scoped wider than it should be. Checked
 * first so a suspicious path under, say, /data/local/tmp never gets
 * silently swallowed by a loose root match.
 */
static const char *kSuspiciousRoots[] = {
    "/data/data/", "/data/user/", "/data/local/tmp/",
    "/sdcard/", "/storage/", "/mnt/",
    nullptr
};

struct ModuleScanCtx {
    std::vector<std::string> unexpected;
    int total = 0;
};

static int module_scan_cb(struct dl_phdr_info *info, size_t /*size*/, void *data) {
    auto *ctx = static_cast<ModuleScanCtx *>(data);
    ctx->total++;

    if (!info->dlpi_name || info->dlpi_name[0] == '\0') {
        // Anonymous/path-less mapping (memfd, JIT blob, etc.) — dl_iterate_phdr
        // only walks objects the dynamic linker actually loaded as ELF
        // modules, so a legit one always has a name; one that doesn't is
        // always worth flagging.
        ctx->unexpected.emplace_back("<anonymous/no-path mapping>");
        return 0;
    }

    const char *name = info->dlpi_name;
    // Our own library, loaded by its real on-disk path under /data/app/...,
    // never matches a root below — allow it by suffix explicitly.
    size_t len = strlen(name);
    static const char *kSelf = "libnative_probes.so";
    size_t selfLen = strlen(kSelf);
    if (len >= selfLen && strcmp(name + (len - selfLen), kSelf) == 0) return 0;

    for (int i = 0; kSuspiciousRoots[i]; i++) {
        if (strncmp(name, kSuspiciousRoots[i], strlen(kSuspiciousRoots[i])) == 0) {
            ctx->unexpected.emplace_back(name);
            return 0;
        }
    }
    for (int i = 0; kAllowlistExact[i]; i++) {
        if (strcmp(name, kAllowlistExact[i]) == 0) return 0;
    }
    for (int i = 0; kAllowlistRoots[i]; i++) {
        if (strncmp(name, kAllowlistRoots[i], strlen(kAllowlistRoots[i])) == 0) return 0;
    }
    // Not under any known-OS root, not a known pseudo-entry, not a
    // suspicious root either — still unrecognized, so flag it rather than
    // silently passing it. Most real false positives are covered above;
    // anything left here is genuinely worth a human look.
    ctx->unexpected.emplace_back(name);
    return 0;
}

static void probe_module_list_anomaly(JNIEnv *env, jobject logger) {
    ModuleScanCtx ctx;
    dl_iterate_phdr(module_scan_cb, &ctx);

    char msg[4096];
    if (ctx.unexpected.empty()) {
        snprintf(msg, sizeof(msg),
                 "[native] dl_iterate_phdr module scan (%d mapped objects) — all on stock allowlist",
                 ctx.total);
        log_pass(env, logger, msg);
    } else {
        std::string joined;
        size_t shown = ctx.unexpected.size() < 12 ? ctx.unexpected.size() : 12;
        for (size_t i = 0; i < shown; i++) {
            if (i) joined += ", ";
            joined += ctx.unexpected[i];
        }
        if (ctx.unexpected.size() > shown) {
            joined += " (+" + std::to_string(ctx.unexpected.size() - shown) + " more)";
        }
        snprintf(msg, sizeof(msg),
                 "[native] dl_iterate_phdr module scan (%d total, %zu unexpected) -> %s",
                 ctx.total, ctx.unexpected.size(), joined.c_str());
        log_leak(env, logger, msg);
    }
}

/* =============== Probe N8: self-tamper detection (is OverlayCanary ITSELF *
 * being watched or patched?) =============================================
 *
 * N1-N7 all ask the same question: "can an ACE/root-detector see our
 * hidden apps". N8 asks a different one: is something interfering with
 * OverlayCanary's OWN process right now. This is genuinely native-only —
 * neither half has a public Java API:
 *
 *   N8a - TracerPid: read directly from /proc/self/status with the SAME
 *         raw syscalls N1-N3 use (not libc fopen/fgets), so a libc-level
 *         hook on file I/O can't hide this either. TracerPid != 0 means
 *         something (gdbserver, a debugger, strace, or a ptrace-based hook
 *         framework) is currently attached to this process as a tracer.
 *
 *   N8b - inline-hook self-baseline: at the moment libnative_probes.so is
 *         loaded (__attribute__((constructor)), the earliest point we can
 *         act from), snapshot the first bytes of a few commonly-hooked
 *         libc entry points. Any later call that finds those bytes
 *         CHANGED proves something patched live code after our baseline —
 *         unambiguous, no opcode/BTI-pattern guessing required.
 *         Honest limit, stated plainly: a hook already installed BEFORE
 *         our .so loaded is baked into the baseline and invisible to this
 *         check. It only catches hooks installed AFTER us, not before —
 *         same blind spot every self-baseline technique has.
 *
 * What a .so does NOT buy you: more access past Android's Binder
 * permission model. SurfaceFlinger/PackageManager/etc. Binder calls are
 * permission-checked SERVER-SIDE by calling UID. Forming the identical
 * call from C++ via dlopen(libgui.so)/dlopen(libbinder.so) instead of Java
 * reflection hits the exact same check and the exact same denial — the
 * service doesn't know or care what language or binary placed the call.
 */

static void probe_tracer_pid(JNIEnv *env, jobject logger) {
    long fd = raw_openat(AT_FDCWD, "/proc/self/status", O_RDONLY, 0);
    if (fd < 0) {
        log_line(env, logger, "  [native] /proc/self/status raw openat failed (unusual)");
        return;
    }
    char buf[4096];
    long total = 0, n;
    while (total < (long) sizeof(buf) - 1 &&
           (n = raw_read((int) fd, buf + total, sizeof(buf) - 1 - total)) > 0) {
        total += n;
    }
    raw_close((int) fd);
    buf[total > 0 ? total : 0] = 0;

    const char *p = strstr(buf, "TracerPid:");
    if (!p) {
        log_line(env, logger, "  [native] TracerPid field not found in /proc/self/status (unusual)");
        return;
    }
    p += strlen("TracerPid:");
    while (*p == ' ' || *p == '\t') p++;
    int tracerPid = atoi(p);

    char msg[192];
    if (tracerPid == 0) {
        snprintf(msg, sizeof(msg),
                 "[native] TracerPid=0 — nothing is ptracing this process right now");
        log_pass(env, logger, msg);
    } else {
        snprintf(msg, sizeof(msg),
                 "[native] TracerPid=%d — something is attached to OverlayCanary as a ptrace "
                 "tracer (debugger, gdbserver, strace, or a ptrace-based hook/injection framework)",
                 tracerPid);
        log_leak(env, logger, msg);
    }
}

struct HookWatch {
    const char *name;
    void *addr;
    unsigned char baseline[16];
    bool have_baseline;
};

// A handful of libc entry points real hooking frameworks commonly target
// (file I/O for root/path-hiding, string search for token-hiding). Kept
// short and specific on purpose — each one needs a correct baseline at
// load time, and a longer list is just more that can go stale, not more
// signal.
static HookWatch g_hookWatch[] = {
    {"open",   nullptr, {0}, false},
    {"openat", nullptr, {0}, false},
    {"read",   nullptr, {0}, false},
    {"strstr", nullptr, {0}, false},
};
static const int kHookWatchCount = (int) (sizeof(g_hookWatch) / sizeof(g_hookWatch[0]));

static void hookwatch_init() {
    for (int i = 0; i < kHookWatchCount; i++) {
        void *addr = dlsym(RTLD_DEFAULT, g_hookWatch[i].name);
        g_hookWatch[i].addr = addr;
        if (addr) {
            memcpy(g_hookWatch[i].baseline, addr, sizeof(g_hookWatch[i].baseline));
            g_hookWatch[i].have_baseline = true;
        }
    }
}

// Runs automatically the moment System.loadLibrary("native_probes")
// dlopen's this .so — the earliest point available to us, so the baseline
// above is taken before as much of the process's lifetime as possible.
__attribute__((constructor))
static void native_probes_on_load() {
    hookwatch_init();
}

static void probe_inline_hook_baseline(JNIEnv *env, jobject logger) {
    int watched = 0, changed = 0;
    std::string detail;
    for (int i = 0; i < kHookWatchCount; i++) {
        if (!g_hookWatch[i].have_baseline) continue;
        watched++;
        unsigned char now[16];
        memcpy(now, g_hookWatch[i].addr, sizeof(now));
        if (memcmp(now, g_hookWatch[i].baseline, sizeof(now)) != 0) {
            changed++;
            if (!detail.empty()) detail += ", ";
            detail += g_hookWatch[i].name;
        }
    }
    char msg[256];
    if (watched == 0) {
        log_line(env, logger, "  [native] inline-hook baseline: dlsym resolved none of the watched symbols (unusual)");
        return;
    }
    if (changed == 0) {
        snprintf(msg, sizeof(msg),
                 "[native] inline-hook baseline (%d libc symbols watched) — bytes unchanged since our own load",
                 watched);
        log_pass(env, logger, msg);
    } else {
        snprintf(msg, sizeof(msg),
                 "[native] inline-hook baseline — %d/%d watched symbol(s) changed since our own load: %s "
                 "(caveat: only catches a hook installed AFTER we loaded, not before)",
                 changed, watched, detail.c_str());
        log_leak(env, logger, msg);
    }
}

/* =============== JNI entry (v6) =============== */

extern "C" JNIEXPORT void JNICALL
Java_com_dayztry_windowspy_AttackProbeV6_runNativeV6(
        JNIEnv *env,
        jclass /* thisClass */,
        jobject logger) {

    if (!cache_logger_methods(env, logger)) {
        ALOGW("cache_logger_methods failed (V6)");
        return;
    }

    log_line(env, logger, "");
    log_line(env, logger, "--- Native generic module-anomaly scan (dl_iterate_phdr) ---");
    probe_module_list_anomaly(env, logger);

    log_line(env, logger, "");
    log_line(env, logger, "--- Native anti-tamper: is OverlayCanary itself being watched/patched? ---");
    probe_tracer_pid(env, logger);
    probe_inline_hook_baseline(env, logger);
}

/* =============== JNI entry (v4) =============== */

extern "C" JNIEXPORT void JNICALL
Java_com_dayztry_windowspy_AttackProbeV4_runAllNative(
        JNIEnv *env,
        jclass /* thisClass */,
        jobject logger,
        jobject context) {

    if (!cache_logger_methods(env, logger)) {
        ALOGW("cache_logger_methods failed");
        return;
    }

    log_line(env, logger, "");
    log_line(env, logger, "### NATIVE PROBES (svc #0 raw syscalls + JNI reflection) ###");

    log_line(env, logger, "");
    log_line(env, logger, "--- Raw syscall path forensics ---");
    probe_root_paths(env, logger);
    probe_path_su(env, logger);
    probe_self_maps_native(env, logger);

    log_line(env, logger, "");
    log_line(env, logger, "--- JNI reflection probes ---");
    probe_native_pm_enum(env, logger, context);
    probe_widevine_device_id(env, logger);
    probe_classloader_chain(env, logger, context);

    log_line(env, logger, "");
    log_line(env, logger, "### NATIVE PROBES DONE ###");
}
