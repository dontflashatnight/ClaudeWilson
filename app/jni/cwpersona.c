/*
 * Native side of the Vector module.
 *
 * Installed through Vector's native_init hook. It provides the libc layer the Java hooks cannot
 * reach: property_get and the /proc/self read paths that leak module/loader residue.
 *
 * The fake /proc files are memfd-backed, so nothing is written to the target's data directory and
 * the caller still receives a normal read-only fd.
 */
#define _GNU_SOURCE

#include <jni.h>
#include <android/log.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <link.h>
#include <net/if.h>
#include <netinet/in.h>
#include <linux/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#include "native_api.h"

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

#define TAG "ClaudeWilsonHook"
#define MAX_PROPS 128
#define MAX_PROP_VALUE 92
#define MAX_HIDDEN_IFACES 32
#define MAX_FAKE_BYTES (16 * 1024 * 1024)

typedef struct prop_info prop_info;
typedef void (*prop_read_cb)(void *cookie, const char *name, const char *value, uint32_t serial);
typedef int (*dl_phdr_cb)(struct dl_phdr_info *info, size_t size, void *data);

static HookFunType hook_func;
static int (*orig_open)(const char *, int, ...);
static int (*orig_openat)(int, const char *, int, ...);
static int (*orig_fstatat)(int, const char *, struct stat *, int);
static int (*orig_faccessat)(int, const char *, int, int);
static FILE *(*orig_fopen)(const char *, const char *);
static int (*orig_property_get)(const char *, char *);
static const prop_info *(*orig_property_find)(const char *);
static int (*orig_property_read)(const prop_info *, char *, char *);
static void (*orig_property_read_callback)(const prop_info *, prop_read_cb, void *);
static int (*orig_dl_iterate_phdr)(dl_phdr_cb, void *);
static int (*orig_getifaddrs)(struct ifaddrs **);
static int (*orig_getsockopt)(int, int, int, void *, socklen_t *);
static int (*orig_uname)(struct utsname *);

/* Vulkan 1.0+ VkPhysicalDeviceProperties ABI layout (exact Khronos spec). */
typedef struct {
    uint32_t apiVersion;
    uint32_t driverVersion;
    uint32_t vendorID;
    uint32_t deviceID;
    uint32_t deviceType;
    char deviceName[256];
    uint8_t pipelineCacheUUID[16];
} cw_vk_props;

typedef struct {
    uint32_t sType;
    void *pNext;
    cw_vk_props properties;
} cw_vk_props2;

typedef void (*vk_get_props_fn)(void *, cw_vk_props *);
typedef void (*vk_get_props2_fn)(void *, cw_vk_props2 *);
typedef const unsigned char *(*gl_get_string_fn)(unsigned int);

static volatile vk_get_props_fn real_vk_get_props;
static volatile vk_get_props2_fn real_vk_get_props2;
static volatile int vk_module_hooked;
static uint32_t spoof_vk_vendor;
static uint32_t spoof_vk_device;
static char spoof_vk_name[256];
static volatile int has_spoofed_vk;
static volatile gl_get_string_fn real_gl_get_string;
static volatile int gles_module_hooked;
static char spoof_gl_vendor[128];
static char spoof_gl_renderer[256];
static volatile int has_spoofed_gles;
static int spoof_cpu_freqs[16];
static volatile int spoof_cpu_freq_count;

typedef struct {
    uint32_t serial;
    uint8_t pad[124];
} cw_prop_sentinel;

static pthread_mutex_t prop_lock = PTHREAD_MUTEX_INITIALIZER;
static char *prop_keys[MAX_PROPS];
static char *prop_values[MAX_PROPS];
static _Alignas(8) cw_prop_sentinel prop_sentinels[MAX_PROPS];
static int prop_count;
static uint8_t spoofed_v6[16];
static char spoofed_v6_hex[33];
static volatile int has_spoofed_v6;
static char *hidden_ifaces[MAX_HIDDEN_IFACES];
static int hidden_iface_count;
static volatile int native_ready;

static int is_cellular_iface(const char *name) {
    if (name == NULL || name[0] == '\0') return 0;
    return strncmp(name, "rmnet", 5) == 0
            || strncmp(name, "r_rmnet", 7) == 0
            || strncmp(name, "rev_rmnet", 9) == 0
            || strncmp(name, "cdma_rmnet", 10) == 0
            || strncmp(name, "ccmni", 5) == 0
            || strncmp(name, "pdp", 3) == 0
            || strncmp(name, "svnet", 5) == 0
            || strncmp(name, "wwan", 4) == 0
            || strncmp(name, "clat", 4) == 0
            || strncmp(name, "epdg", 4) == 0
            || strncmp(name, "v4-rmnet", 8) == 0
            || strncmp(name, "v4-ccmni", 8) == 0;
}

static int is_vpn_iface(const char *name) {
    if (name == NULL || name[0] == '\0') return 0;
    pthread_mutex_lock(&prop_lock);
    for (int i = 0; i < hidden_iface_count; i++) {
        if (hidden_ifaces[i] != NULL && strcmp(hidden_ifaces[i], name) == 0) {
            pthread_mutex_unlock(&prop_lock);
            return 1;
        }
    }
    pthread_mutex_unlock(&prop_lock);
    return strncmp(name, "tun", 3) == 0
            || strncmp(name, "tap", 3) == 0
            || strncmp(name, "ppp", 3) == 0
            || strncmp(name, "wg", 2) == 0
            || strncmp(name, "utun", 4) == 0
            || strncmp(name, "clash", 5) == 0
            || strncmp(name, "netproxy", 8) == 0
            || strncmp(name, "singbox", 7) == 0
            || strncmp(name, "sing-box", 8) == 0
            || strncmp(name, "mihomo", 6) == 0
            || strcmp(name, "Meta") == 0
            || strcmp(name, "meta") == 0
            || strncmp(name, "meta0", 5) == 0
            || strncmp(name, "meta1", 5) == 0
            || strncmp(name, "meta_", 5) == 0
            || strncmp(name, "meta-", 5) == 0
            || strncmp(name, "xray", 4) == 0
            || strncmp(name, "v2ray", 5) == 0
            || strncmp(name, "nekobox", 7) == 0
            || strncmp(name, "flclash", 7) == 0
            || strncmp(name, "hiddify", 7) == 0
            || strncmp(name, "karing", 6) == 0
            || strncmp(name, "exclave", 7) == 0
            || strncmp(name, "surfboard", 9) == 0
            || strncmp(name, "shadowsocks", 11) == 0
            || strncmp(name, "awg", 3) == 0
            || strncmp(name, "amnezia", 7) == 0
            || strncmp(name, "warp", 4) == 0
            || strncmp(name, "ovpn", 4) == 0
            || strncmp(name, "zerotier", 8) == 0
            || strncmp(name, "adguard", 7) == 0
            || strncmp(name, "tproxy", 6) == 0
            || strncmp(name, "tailscale", 9) == 0
            || strncmp(name, "ipsec", 5) == 0;
}

static int is_global_v6_bytes(const uint8_t b[16]) {
    int all_zero = 1;
    for (int i = 0; i < 16; i++) {
        if (b[i] != 0) {
            all_zero = 0;
            break;
        }
    }
    if (all_zero) return 0;
    // Loopback ::1
    int loopback = 1;
    for (int i = 0; i < 15; i++) {
        if (b[i] != 0) {
            loopback = 0;
            break;
        }
    }
    if (loopback && b[15] == 1) return 0;
    // Link-local fe80::/10
    if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) return 0;
    // Multicast ff00::/8
    if (b[0] == 0xff) return 0;
    return 1;
}

static int is_proc_path(const char *path) {
    if (path == NULL || strncmp(path, "/proc/", 6) != 0) return 0;
    const char *base = strrchr(path, '/');
    if (base == NULL) return 0;
    base++;
    return strcmp(base, "maps") == 0 || strcmp(base, "smaps") == 0
            || strcmp(base, "smaps_rollup") == 0
            || strcmp(base, "status") == 0 || strcmp(base, "stat") == 0
            || strcmp(base, "if_inet6") == 0;
}

static int is_hidden_root_path(const char *path) {
    if (path == NULL || path[0] == '\0') return 0;
    static const char *const exact[] = {
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
            "/vendor/bin/su", "/data/local/su", "/data/local/bin/su",
            "/data/local/xbin/su", "/system/app/Superuser.apk",
            "/cache/magisk.log", "/data/adb/ksud", "/data/adb/magisk",
            "/data/adb/ksu", "/data/adb/ap", "/data/adb/lspd",
            "/data/adb/modules", "/data/adb/tricky_store", "/data/adb/teesim",
            "/dev/.magisk", "/sbin/.magisk"
    };
    for (size_t i = 0; i < sizeof(exact) / sizeof(exact[0]); i++) {
        if (strcmp(path, exact[i]) == 0) return 1;
    }
    return strncmp(path, "/data/adb/magisk/", 17) == 0
            || strncmp(path, "/data/adb/ksu/", 14) == 0
            || strncmp(path, "/data/adb/ap/", 13) == 0
            || strncmp(path, "/data/adb/lspd/", 15) == 0
            || strncmp(path, "/data/adb/modules/", 18) == 0
            || strncmp(path, "/data/adb/tricky_store/", 23) == 0
            || strncmp(path, "/data/adb/teesim/", 17) == 0
            || strncmp(path, "/dev/.magisk/", 13) == 0
            || strncmp(path, "/sbin/.magisk/", 14) == 0;
}

static int should_drop(const char *line, size_t len) {
    static const char *terms[] = {
            "cwpersona", "claudewilson", "vector", "lsplant", "zygisk",
            "frida", "gum-js", "finject", "linjector", "libbrid",
    };
    for (size_t i = 0; i < sizeof(terms) / sizeof(terms[0]); i++) {
        size_t term_len = strlen(terms[i]);
        if (term_len <= len && memmem(line, len, terms[i], term_len) != NULL) return 1;
    }
    return 0;
}

static int append(char *dst, size_t cap, size_t *used, const char *src, size_t n) {
    if (*used + n >= cap) return 0;
    memcpy(dst + *used, src, n);
    *used += n;
    return 1;
}

static int sanitize_proc(const char *path, char *data, size_t size) {
    const char *base = strrchr(path, '/');
    if (base == NULL) return (int) size;
    base++;
    if (strcmp(base, "if_inet6") == 0) {
        char v6_hex[33];
        int use_v6 = 0;
        pthread_mutex_lock(&prop_lock);
        if (has_spoofed_v6) {
            memcpy(v6_hex, spoofed_v6_hex, 33);
            use_v6 = 1;
        }
        pthread_mutex_unlock(&prop_lock);

        char *out = malloc(size + 64);
        if (out == NULL) return (int) size;
        size_t used = 0;
        char *line = data;
        while (line < data + size) {
            char *nl = memchr(line, '\n', (size_t) (data + size - line));
            size_t len = nl == NULL ? (size_t) (data + size - line) : (size_t) (nl - line) + 1;
            char addr_tok[40] = {0};
            char idx_tok[16] = {0};
            char plen_tok[16] = {0};
            char scope_tok[16] = {0};
            char flags_tok[16] = {0};
            char iface_tok[64] = {0};
            char tmp[256];
            size_t copy_len = len < sizeof(tmp) - 1 ? len : sizeof(tmp) - 1;
            memcpy(tmp, line, copy_len);
            tmp[copy_len] = '\0';
            int fields = sscanf(tmp, "%39s %15s %15s %15s %15s %63s",
                                addr_tok, idx_tok, plen_tok, scope_tok, flags_tok, iface_tok);
            if (fields == 6) {
                if (is_vpn_iface(iface_tok)) {
                    // Drop VPN tunnel interface entry completely.
                } else if (strcmp(scope_tok, "00") == 0) {
                    // Global unicast IPv6: rewrite with regional spoofed IPv6 or strip.
                    if (use_v6 && strlen(addr_tok) == 32 && len >= 32) {
                        append(out, size + 64, &used, v6_hex, 32);
                        append(out, size + 64, &used, line + 32, len - 32);
                    }
                } else {
                    append(out, size + 64, &used, line, len);
                }
            } else {
                append(out, size + 64, &used, line, len);
            }
            if (nl == NULL) break;
            line = nl + 1;
        }
        if (used > 0) {
            memcpy(data, out, used);
        }
        free(out);
        return (int) used;
    }
    if (strcmp(base, "status") == 0) {
        char *out = malloc(size + 64);
        if (out == NULL) return (int) size;
        size_t used = 0;
        char *line = data;
        while (line < data + size) {
            char *nl = memchr(line, '\n', (size_t) (data + size - line));
            size_t len = nl == NULL ? (size_t) (data + size - line) : (size_t) (nl - line) + 1;
            if (strncmp(line, "TracerPid:", 10) == 0) {
                const char *zero = "TracerPid:\t0\n";
                append(out, size + 64, &used, zero, strlen(zero));
            } else {
                append(out, size + 64, &used, line, len);
            }
            if (nl == NULL) break;
            line = nl + 1;
        }
        if (used == 0) {
            free(out);
            return (int) size;
        }
        memcpy(data, out, used);
        free(out);
        return (int) used;
    }

    char *out = malloc(size + 1);
    if (out == NULL) return (int) size;
    size_t used = 0;
    char *line = data;
    while (line < data + size) {
        char *nl = memchr(line, '\n', (size_t) (data + size - line));
        size_t len = nl == NULL ? (size_t) (data + size - line) : (size_t) (nl - line) + 1;
        if (!should_drop(line, len) || len == 0) {
            append(out, size + 1, &used, line, len);
        }
        if (nl == NULL) break;
        line = nl + 1;
    }
    memcpy(data, out, used);
    free(out);
    return (int) used;
}

typedef struct {
    int wfd;
    char *data;
    size_t offset;
    size_t len;
} pipe_writer_args;

static void *pipe_writer_thread(void *arg) {
    pipe_writer_args *w = (pipe_writer_args *) arg;
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &mask, NULL);

    size_t written = w->offset;
    while (written < w->len) {
        ssize_t n = write(w->wfd, w->data + written, w->len - written);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        written += (size_t) n;
    }
    close(w->wfd);
    free(w->data);
    free(w);
    return NULL;
}

static int pipe_fallback(char *data, size_t len, int *owns_data) {
    *owns_data = 0;
    int pfd[2];
    if (pipe2(pfd, O_CLOEXEC) != 0) return -1;
#ifdef F_SETPIPE_SZ
    if (len > 65536) {
        (void) fcntl(pfd[1], F_SETPIPE_SZ, (int) (len + 4096));
    }
#endif
    int fl = fcntl(pfd[1], F_GETFL, 0);
    if (fl >= 0) {
        (void) fcntl(pfd[1], F_SETFL, fl | O_NONBLOCK);
    }
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(pfd[1], data + written, len - written);
        if (n > 0) {
            written += (size_t) n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (fl >= 0) {
                (void) fcntl(pfd[1], F_SETFL, fl & ~O_NONBLOCK);
            }
            pipe_writer_args *w = (pipe_writer_args *) malloc(sizeof(*w));
            if (w == NULL) {
                close(pfd[0]);
                close(pfd[1]);
                return -1;
            }
            w->wfd = pfd[1];
            w->data = data;
            w->offset = written;
            w->len = len;
            pthread_attr_t attr;
            pthread_attr_init(&attr);
            pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
            pthread_t tid;
            int rc = pthread_create(&tid, &attr, pipe_writer_thread, w);
            pthread_attr_destroy(&attr);
            if (rc != 0) {
                free(w);
                close(pfd[0]);
                close(pfd[1]);
                return -1;
            }
            *owns_data = 1;
            return pfd[0];
        }
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    close(pfd[1]);
    return pfd[0];
}

static int fake_proc_fd(const char *path) {
    int real = (int) syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    if (real < 0) return -1;
    char *data = malloc(MAX_FAKE_BYTES);
    if (data == NULL) {
        close(real);
        return -1;
    }
    ssize_t total = 0;
    while (total < MAX_FAKE_BYTES) {
        ssize_t n = read(real, data + total, (size_t) (MAX_FAKE_BYTES - total));
        if (n <= 0) break;
        total += n;
    }
    close(real);
    if (total <= 0) {
        free(data);
        return -1;
    }
    int clean = sanitize_proc(path, data, (size_t) total);
    if (clean < 0) {
        free(data);
        return -1;
    }
    int fd = (int) syscall(SYS_memfd_create, "", MFD_CLOEXEC);
    if (fd < 0) {
        int owns_data = 0;
        fd = pipe_fallback(data, (size_t) clean, &owns_data);
        if (!owns_data) {
            free(data);
        }
        return fd;
    }
    ssize_t written = 0;
    while (written < clean) {
        ssize_t n = write(fd, data + written, (size_t) (clean - written));
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            close(fd);
            free(data);
            return -1;
        }
        written += n;
    }
    free(data);
    lseek(fd, 0, SEEK_SET);
    return fd;
}

static int is_cpufreq_max_path(const char *path, int *cpu_idx_out) {
    if (path == NULL || spoof_cpu_freq_count <= 0) return 0;
    const char *prefix = "/sys/devices/system/cpu/cpu";
    size_t plen = strlen(prefix);
    if (strncmp(path, prefix, plen) != 0) return 0;
    const char *p = path + plen;
    if (*p < '0' || *p > '9') return 0;
    int idx = 0;
    while (*p >= '0' && *p <= '9') {
        idx = idx * 10 + (*p - '0');
        if (idx > 64) return 0;
        p++;
    }
    if (strcmp(p, "/cpufreq/cpuinfo_max_freq") != 0
            && strcmp(p, "/cpufreq/scaling_max_freq") != 0) {
        return 0;
    }
    if (cpu_idx_out != NULL) *cpu_idx_out = idx;
    return 1;
}

static int fake_cpufreq_fd(int cpu_idx) {
    pthread_mutex_lock(&prop_lock);
    int cnt = spoof_cpu_freq_count;
    int freq = 0;
    if (cnt > 0 && cpu_idx >= 0) {
        int slot = cpu_idx < cnt ? cpu_idx : (cnt - 1);
        freq = spoof_cpu_freqs[slot];
    }
    pthread_mutex_unlock(&prop_lock);
    if (freq <= 0) return -1;
    char buf[32];
    int len = snprintf(buf, sizeof(buf), "%d\n", freq);
    if (len <= 0) return -1;
    int fd = (int) syscall(SYS_memfd_create, "", MFD_CLOEXEC);
    if (fd < 0) {
        char *heap_buf = (char *) malloc((size_t) len);
        if (heap_buf == NULL) return -1;
        memcpy(heap_buf, buf, (size_t) len);
        int owns_data = 0;
        fd = pipe_fallback(heap_buf, (size_t) len, &owns_data);
        if (!owns_data) free(heap_buf);
        return fd;
    }
    if (write(fd, buf, (size_t) len) != (ssize_t) len) {
        close(fd);
        return -1;
    }
    lseek(fd, 0, SEEK_SET);
    return fd;
}

static int cw_open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t) va_arg(ap, int);
        va_end(ap);
    }
    if (orig_open == NULL) {
        errno = ENOSYS;
        return -1;
    }
    if (is_hidden_root_path(path)) {
        errno = ENOENT;
        return -1;
    }
    if ((flags & O_ACCMODE) == O_RDONLY) {
        int cpu_idx = -1;
        if (is_cpufreq_max_path(path, &cpu_idx)) {
            int fd = fake_cpufreq_fd(cpu_idx);
            if (fd >= 0) return fd;
        }
        if (is_proc_path(path)) {
            int fd = fake_proc_fd(path);
            if (fd >= 0) return fd;
        }
    }
    return orig_open(path, flags, mode);
}

static int cw_openat(int dirfd, const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t) va_arg(ap, int);
        va_end(ap);
    }
    if (orig_openat == NULL) {
        errno = ENOSYS;
        return -1;
    }
    if (is_hidden_root_path(path)) {
        errno = ENOENT;
        return -1;
    }
    if ((flags & O_ACCMODE) == O_RDONLY) {
        int cpu_idx = -1;
        if (is_cpufreq_max_path(path, &cpu_idx)) {
            int fd = fake_cpufreq_fd(cpu_idx);
            if (fd >= 0) return fd;
        }
        if (is_proc_path(path)) {
            int fd = fake_proc_fd(path);
            if (fd >= 0) return fd;
        }
    }
    return orig_openat(dirfd, path, flags, mode);
}

static int cw_fstatat(int dirfd, const char *path, struct stat *st, int flags) {
    if (is_hidden_root_path(path)) {
        errno = ENOENT;
        return -1;
    }
    if (orig_fstatat == NULL) {
        errno = ENOSYS;
        return -1;
    }
    return orig_fstatat(dirfd, path, st, flags);
}

static int cw_faccessat(int dirfd, const char *path, int mode, int flags) {
    if (is_hidden_root_path(path)) {
        errno = ENOENT;
        return -1;
    }
    if (orig_faccessat == NULL) {
        errno = ENOSYS;
        return -1;
    }
    return orig_faccessat(dirfd, path, mode, flags);
}

static FILE *cw_fopen(const char *path, const char *mode) {
    if (orig_fopen == NULL) {
        errno = ENOSYS;
        return NULL;
    }
    if (mode != NULL && mode[0] == 'r' && strchr(mode, '+') == NULL) {
        int cpu_idx = -1;
        if (is_cpufreq_max_path(path, &cpu_idx)) {
            int fd = fake_cpufreq_fd(cpu_idx);
            if (fd >= 0) return fdopen(fd, mode);
        }
        if (is_proc_path(path)) {
            int fd = fake_proc_fd(path);
            if (fd >= 0) return fdopen(fd, mode);
        }
    }
    return orig_fopen(path, mode);
}

static int property_lookup(const char *name, char *value) {
    if (name == NULL || value == NULL) return -1;
    int found = -1;
    pthread_mutex_lock(&prop_lock);
    for (int i = 0; i < prop_count; i++) {
        if (prop_keys[i] != NULL && prop_values[i] != NULL
                && strcmp(prop_keys[i], name) == 0) {
            size_t len = strlen(prop_values[i]);
            if (len > MAX_PROP_VALUE - 1) len = MAX_PROP_VALUE - 1;
            memcpy(value, prop_values[i], len);
            value[len] = '\0';
            found = (int) len;
            break;
        }
    }
    pthread_mutex_unlock(&prop_lock);
    return found;
}

static int cw_property_get(const char *name, char *value) {
    if (name != NULL && value != NULL) {
        int n = property_lookup(name, value);
        if (n >= 0) return n;
    }
    if (orig_property_get == NULL) return 0;
    return orig_property_get(name, value);
}

static const prop_info *cw_property_find(const char *name) {
    const prop_info *real = orig_property_find != NULL ? orig_property_find(name) : NULL;
    if (real != NULL || name == NULL) return real;
    const prop_info *sentinel = NULL;
    pthread_mutex_lock(&prop_lock);
    for (int i = 0; i < prop_count; i++) {
        if (prop_keys[i] != NULL && strcmp(prop_keys[i], name) == 0) {
            prop_sentinels[i].serial = 1U;
            sentinel = (const prop_info *) &prop_sentinels[i];
            break;
        }
    }
    pthread_mutex_unlock(&prop_lock);
    return sentinel;
}

typedef struct {
    prop_read_cb callback;
    void *cookie;
} prop_cb_ctx;

static void prop_cb_trampoline(void *ctx_ptr, const char *name, const char *value,
                               uint32_t serial) {
    prop_cb_ctx *ctx = (prop_cb_ctx *) ctx_ptr;
    if (name != NULL) {
        char buf[MAX_PROP_VALUE];
        if (property_lookup(name, buf) >= 0) {
            ctx->callback(ctx->cookie, name, buf, serial);
            return;
        }
    }
    ctx->callback(ctx->cookie, name, value, serial);
}

static int cw_property_read(const prop_info *pi, char *name, char *value) {
    if (pi == NULL) return 0;
    const cw_prop_sentinel *raw = (const cw_prop_sentinel *) pi;
    if (raw >= prop_sentinels && raw < prop_sentinels + MAX_PROPS) {
        int idx = (int) (raw - prop_sentinels);
        int vlen_out = 0;
        pthread_mutex_lock(&prop_lock);
        if (idx >= 0 && idx < prop_count && prop_keys[idx] != NULL && prop_values[idx] != NULL) {
            if (name != NULL) {
                size_t klen = strlen(prop_keys[idx]);
                if (klen >= 32) klen = 31;
                memcpy(name, prop_keys[idx], klen);
                name[klen] = '\0';
            }
            if (value != NULL) {
                size_t vlen = strlen(prop_values[idx]);
                if (vlen >= MAX_PROP_VALUE) vlen = MAX_PROP_VALUE - 1;
                memcpy(value, prop_values[idx], vlen);
                value[vlen] = '\0';
                vlen_out = (int) vlen;
            }
        }
        pthread_mutex_unlock(&prop_lock);
        return vlen_out;
    }
    if (orig_property_read == NULL) return 0;
    char local_name[128];
    char *name_target = name != NULL ? name : local_name;
    local_name[0] = '\0';
    int rc = orig_property_read(pi, name_target, value);
    if (name_target[0] != '\0' && value != NULL) {
        char buf[MAX_PROP_VALUE];
        int n = property_lookup(name_target, buf);
        if (n >= 0) {
            memcpy(value, buf, (size_t) n + 1);
            return n;
        }
    }
    return rc;
}

static void cw_property_read_callback(const prop_info *pi, prop_read_cb callback, void *cookie) {
    if (pi == NULL || callback == NULL) return;
    const cw_prop_sentinel *raw = (const cw_prop_sentinel *) pi;
    if (raw >= prop_sentinels && raw < prop_sentinels + MAX_PROPS) {
        int idx = (int) (raw - prop_sentinels);
        char key_buf[128];
        char val_buf[MAX_PROP_VALUE];
        int valid = 0;
        pthread_mutex_lock(&prop_lock);
        if (idx >= 0 && idx < prop_count && prop_keys[idx] != NULL && prop_values[idx] != NULL) {
            size_t klen = strlen(prop_keys[idx]);
            if (klen >= sizeof(key_buf)) klen = sizeof(key_buf) - 1;
            memcpy(key_buf, prop_keys[idx], klen);
            key_buf[klen] = '\0';
            size_t vlen = strlen(prop_values[idx]);
            if (vlen >= sizeof(val_buf)) vlen = sizeof(val_buf) - 1;
            memcpy(val_buf, prop_values[idx], vlen);
            val_buf[vlen] = '\0';
            valid = 1;
        }
        pthread_mutex_unlock(&prop_lock);
        if (valid) {
            callback(cookie, key_buf, val_buf, 1U);
        }
        return;
    }
    if (orig_property_read_callback == NULL) return;
    prop_cb_ctx ctx = { callback, cookie };
    orig_property_read_callback(pi, prop_cb_trampoline, &ctx);
}

typedef struct {
    dl_phdr_cb callback;
    void *data;
} dl_cb_ctx;

static int dl_cb_trampoline(struct dl_phdr_info *info, size_t size, void *ctx_ptr) {
    dl_cb_ctx *ctx = (dl_cb_ctx *) ctx_ptr;
    if (info != NULL && info->dlpi_name != NULL && info->dlpi_name[0] != '\0') {
        size_t nlen = strlen(info->dlpi_name);
        if (should_drop(info->dlpi_name, nlen)) {
            return 0;
        }
    }
    return ctx->callback(info, size, ctx->data);
}

static int cw_dl_iterate_phdr(dl_phdr_cb callback, void *data) {
    if (orig_dl_iterate_phdr == NULL) return 0;
    if (callback == NULL) return orig_dl_iterate_phdr(callback, data);
    dl_cb_ctx ctx = { callback, data };
    return orig_dl_iterate_phdr(dl_cb_trampoline, &ctx);
}

static void sanitize_ifaddrs(struct ifaddrs *head) {
    static const uint8_t fallback_ll[16] = {
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    };
    uint8_t v6[16];
    int use_v6 = 0;
    pthread_mutex_lock(&prop_lock);
    if (has_spoofed_v6) {
        memcpy(v6, spoofed_v6, 16);
        use_v6 = 1;
    }
    pthread_mutex_unlock(&prop_lock);

    for (struct ifaddrs *ifa = head; ifa != NULL; ifa = ifa->ifa_next) {
        int vpn = is_vpn_iface(ifa->ifa_name)
                || (((ifa->ifa_flags & IFF_POINTOPOINT) != 0)
                        && ifa->ifa_name != NULL
                        && strcmp(ifa->ifa_name, "lo") != 0
                        && !is_cellular_iface(ifa->ifa_name));
        if (vpn) {
            ifa->ifa_flags &= ~(unsigned int) (IFF_UP | IFF_RUNNING);
        }
        if (ifa->ifa_addr != NULL && ifa->ifa_addr->sa_family == AF_INET6) {
            struct sockaddr_in6 *s6 = (struct sockaddr_in6 *) ifa->ifa_addr;
            if (is_global_v6_bytes(s6->sin6_addr.s6_addr)) {
                if (vpn || !use_v6) {
                    memcpy(s6->sin6_addr.s6_addr, fallback_ll, 16);
                } else {
                    memcpy(s6->sin6_addr.s6_addr, v6, 16);
                }
            }
        }
    }
}

static int cw_getifaddrs(struct ifaddrs **ifap) {
    if (orig_getifaddrs == NULL) {
        errno = ENOSYS;
        return -1;
    }
    int rc = orig_getifaddrs(ifap);
    if (rc == 0 && ifap != NULL && *ifap != NULL) {
        sanitize_ifaddrs(*ifap);
    }
    return rc;
}

static int cw_getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen) {
    if (orig_getsockopt == NULL) {
        errno = ENOSYS;
        return -1;
    }
    int rc = orig_getsockopt(sockfd, level, optname, optval, optlen);
    if (rc == 0 && level == IPPROTO_TCP && optname == TCP_INFO
            && optval != NULL && optlen != NULL
            && *optlen >= (socklen_t) (offsetof(struct tcp_info, tcpi_rttvar) + sizeof(uint32_t))) {
        struct tcp_info *ti = (struct tcp_info *) optval;
        /* Local TUN Fake-IP proxies terminate TCP SYN-ACK in <5ms while TLS travels WAN. */
        if (ti->tcpi_rtt > 0U && ti->tcpi_rtt < 5000U) {
            struct timespec ts;
            uint32_t mix = (uint32_t) sockfd * 2654435761U;
            if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
                mix ^= (uint32_t) (ts.tv_nsec >> 6) ^ (uint32_t) ts.tv_sec;
            }
            uint32_t rtt = 44000U + (mix % 24000U); /* 44..68 ms realistic WAN RTT */
            uint32_t rttvar = (rtt / 4U) + (mix % 2500U);
            ti->tcpi_rtt = rtt;
            ti->tcpi_rttvar = rttvar;
            if (*optlen >= (socklen_t) (offsetof(struct tcp_info, tcpi_advmss) + sizeof(uint32_t))
                    && (ti->tcpi_advmss > 1460U || ti->tcpi_advmss < 1200U)) {
                ti->tcpi_advmss = 1440U;
            }
#ifdef TCP_INFO
            if (*optlen >= (socklen_t) (offsetof(struct tcp_info, tcpi_min_rtt) + sizeof(uint32_t))) {
                ti->tcpi_min_rtt = rtt > 4000U ? (rtt - 3500U) : rtt;
            }
#endif
        }
    }
    return rc;
}

static void strip_kernel_suffix(char *buf, size_t cap) {
    if (buf == NULL || cap == 0) return;
    buf[cap - 1] = '\0';
    static const char *markers[] = {
            "-ksu", "-kernelsu", "-sukisu", "-lineage", "-magisk", "-apatch", "-dirty",
    };
    size_t len = strlen(buf);
    size_t cut = len;
    for (size_t i = 0; i < sizeof(markers) / sizeof(markers[0]); i++) {
        size_t mlen = strlen(markers[i]);
        for (size_t pos = 1; pos + mlen <= len; pos++) {
            int match = 1;
            for (size_t k = 0; k < mlen; k++) {
                char c = buf[pos + k];
                if (c >= 'A' && c <= 'Z') c = (char) (c + ('a' - 'A'));
                if (c != markers[i][k]) {
                    match = 0;
                    break;
                }
            }
            if (match && pos < cut) {
                cut = pos;
                break;
            }
        }
    }
    if (cut < len) {
        buf[cut] = '\0';
    }
}

static int cw_uname(struct utsname *buf) {
    if (orig_uname == NULL) {
        errno = ENOSYS;
        return -1;
    }
    int rc = orig_uname(buf);
    if (rc == 0 && buf != NULL) {
        strip_kernel_suffix(buf->release, sizeof(buf->release));
    }
    return rc;
}

static int is_hwui_render_thread(void) {
    char tname[16];
    memset(tname, 0, sizeof(tname));
    if (prctl(PR_GET_NAME, (unsigned long) tname, 0, 0, 0) == 0) {
        return strcmp(tname, "RenderThread") == 0;
    }
    return 0;
}

static void apply_vk_props_override(cw_vk_props *p) {
    if (p == NULL || !has_spoofed_vk || is_hwui_render_thread()) return;
    pthread_mutex_lock(&prop_lock);
    if (has_spoofed_vk && spoof_vk_name[0] != '\0') {
        if (spoof_vk_vendor != 0U) p->vendorID = spoof_vk_vendor;
        if (spoof_vk_device != 0U) p->deviceID = spoof_vk_device;
        memset(p->deviceName, 0, sizeof(p->deviceName));
        strncpy(p->deviceName, spoof_vk_name, sizeof(p->deviceName) - 1);
    }
    pthread_mutex_unlock(&prop_lock);
}

static void cw_vkGetPhysicalDeviceProperties(void *physDev, cw_vk_props *p) {
    vk_get_props_fn fn = real_vk_get_props;
    if (fn != NULL) fn(physDev, p);
    apply_vk_props_override(p);
}

static void cw_vkGetPhysicalDeviceProperties2(void *physDev, cw_vk_props2 *p2) {
    vk_get_props2_fn fn = real_vk_get_props2;
    if (fn != NULL) fn(physDev, p2);
    if (p2 != NULL) apply_vk_props_override(&p2->properties);
}

static void hook_vulkan_handle(void *handle) {
    if (handle == NULL || hook_func == NULL || vk_module_hooked) return;
    vk_module_hooked = 1;
    /* Do NOT inline-hook vkGetInstanceProcAddr: on Android 15+ ARMv9.2 hardware BTI
     * (Snapdragon 8 Elite / SCTLR_EL1.BT0=1), libvulkan.so's vkGetInstanceProcAddr is an
     * 8-byte stub (`bti c; b internal_paciasp`). Inline-hooking it causes Dobby to set the
     * original pointer directly to the internal `paciasp` (no `bti c`), triggering SIGILL
     * on RenderThread's first indirect `blr`. Hook only the self-contained 16-byte
     * vkGetPhysicalDeviceProperties / vkGetPhysicalDeviceProperties2 dispatchers instead. */
    void *fn_p1 = dlsym(handle, "vkGetPhysicalDeviceProperties");
    if (fn_p1 != NULL) {
        hook_func(fn_p1, (void *) cw_vkGetPhysicalDeviceProperties,
                  (void **) &real_vk_get_props);
    }
    void *fn_p2 = dlsym(handle, "vkGetPhysicalDeviceProperties2");
    if (fn_p2 != NULL) {
        hook_func(fn_p2, (void *) cw_vkGetPhysicalDeviceProperties2,
                  (void **) &real_vk_get_props2);
    }
}

static const unsigned char *cw_glGetString(unsigned int name) {
    if (has_spoofed_gles && !is_hwui_render_thread()) {
        if (name == 0x1F00U && spoof_gl_vendor[0] != '\0') {
            return (const unsigned char *) spoof_gl_vendor;
        }
        if (name == 0x1F01U && spoof_gl_renderer[0] != '\0') {
            return (const unsigned char *) spoof_gl_renderer;
        }
    }
    gl_get_string_fn fn = real_gl_get_string;
    return fn != NULL ? fn(name) : NULL;
}

static void hook_gles_handle(void *handle) {
    if (handle == NULL || hook_func == NULL || gles_module_hooked) return;
    gles_module_hooked = 1;
    void *fn_gl = dlsym(handle, "glGetString");
    if (fn_gl != NULL) {
        hook_func(fn_gl, (void *) cw_glGetString, (void **) &real_gl_get_string);
    }
}

static void cw_on_module_loaded(const char *name, void *handle) {
    if (name == NULL || handle == NULL) return;
    if (!vk_module_hooked && strstr(name, "libvulkan.so") != NULL) {
        hook_vulkan_handle(handle);
    }
    if (!gles_module_hooked && strstr(name, "libGLESv2.so") != NULL) {
        hook_gles_handle(handle);
    }
}

JNIEXPORT void JNICALL
Java_com_walter_claudewilson_hook_NativeHooks_configure(JNIEnv *env, jclass clazz,
                                                        jobjectArray keys,
                                                        jobjectArray values) {
    (void) clazz;
    if (keys == NULL || values == NULL) return;
    jsize nk = (*env)->GetArrayLength(env, keys);
    jsize nv = (*env)->GetArrayLength(env, values);
    jsize n = nk < nv ? nk : nv;
    if (n > MAX_PROPS) n = MAX_PROPS;
    pthread_mutex_lock(&prop_lock);
    for (int i = 0; i < prop_count; i++) {
        free(prop_keys[i]);
        free(prop_values[i]);
        prop_keys[i] = NULL;
        prop_values[i] = NULL;
    }
    prop_count = 0;
    for (jsize i = 0; i < n; i++) {
        jstring jk = (jstring) (*env)->GetObjectArrayElement(env, keys, i);
        jstring jv = (jstring) (*env)->GetObjectArrayElement(env, values, i);
        if (jk != NULL && jv != NULL) {
            const char *k = (*env)->GetStringUTFChars(env, jk, NULL);
            const char *v = (*env)->GetStringUTFChars(env, jv, NULL);
            if (k != NULL && v != NULL) {
                char *kd = strdup(k);
                char *vd = strdup(v);
                if (kd != NULL && vd != NULL) {
                    prop_keys[prop_count] = kd;
                    prop_values[prop_count] = vd;
                    prop_sentinels[prop_count].serial = 1U;
                    prop_count++;
                } else {
                    free(kd);
                    free(vd);
                }
            }
            if (k != NULL) (*env)->ReleaseStringUTFChars(env, jk, k);
            if (v != NULL) (*env)->ReleaseStringUTFChars(env, jv, v);
        }
        if (jk != NULL) (*env)->DeleteLocalRef(env, jk);
        if (jv != NULL) (*env)->DeleteLocalRef(env, jv);
    }
    pthread_mutex_unlock(&prop_lock);
    native_ready = 1;
}

JNIEXPORT void JNICALL
Java_com_walter_claudewilson_hook_NativeHooks_configureIpv6(JNIEnv *env, jclass clazz,
                                                            jbyteArray addr16) {
    (void) clazz;
    pthread_mutex_lock(&prop_lock);
    has_spoofed_v6 = 0;
    memset(spoofed_v6, 0, sizeof(spoofed_v6));
    memset(spoofed_v6_hex, 0, sizeof(spoofed_v6_hex));
    if (addr16 != NULL && (*env)->GetArrayLength(env, addr16) == 16) {
        jbyte buf[16];
        (*env)->GetByteArrayRegion(env, addr16, 0, 16, buf);
        for (int i = 0; i < 16; i++) {
            uint8_t b = (uint8_t) buf[i];
            spoofed_v6[i] = b;
            snprintf(spoofed_v6_hex + (i * 2), 3, "%02x", (unsigned int) b);
        }
        spoofed_v6_hex[32] = '\0';
        has_spoofed_v6 = 1;
    }
    pthread_mutex_unlock(&prop_lock);
}

JNIEXPORT void JNICALL
Java_com_walter_claudewilson_hook_NativeHooks_configureHiddenIfaces(JNIEnv *env, jclass clazz,
                                                                    jobjectArray ifaces) {
    (void) clazz;
    pthread_mutex_lock(&prop_lock);
    for (int i = 0; i < hidden_iface_count; i++) {
        free(hidden_ifaces[i]);
        hidden_ifaces[i] = NULL;
    }
    hidden_iface_count = 0;
    if (ifaces != NULL) {
        jsize n = (*env)->GetArrayLength(env, ifaces);
        if (n > MAX_HIDDEN_IFACES) n = MAX_HIDDEN_IFACES;
        for (jsize i = 0; i < n; i++) {
            jstring js = (jstring) (*env)->GetObjectArrayElement(env, ifaces, i);
            if (js != NULL) {
                const char *s = (*env)->GetStringUTFChars(env, js, NULL);
                if (s != NULL && s[0] != '\0') {
                    char *dup = strdup(s);
                    if (dup != NULL) {
                        hidden_ifaces[hidden_iface_count++] = dup;
                    }
                }
                if (s != NULL) (*env)->ReleaseStringUTFChars(env, js, s);
                (*env)->DeleteLocalRef(env, js);
            }
        }
    }
    pthread_mutex_unlock(&prop_lock);
}

JNIEXPORT void JNICALL
Java_com_walter_claudewilson_hook_NativeHooks_configureVulkan(JNIEnv *env, jclass clazz,
                                                              jint vendorId, jint deviceId,
                                                              jstring deviceName) {
    (void) clazz;
    int should_check_vk = 0;
    pthread_mutex_lock(&prop_lock);
    has_spoofed_vk = 0;
    spoof_vk_vendor = 0U;
    spoof_vk_device = 0U;
    memset(spoof_vk_name, 0, sizeof(spoof_vk_name));
    if (deviceName != NULL && vendorId != 0) {
        const char *s = (*env)->GetStringUTFChars(env, deviceName, NULL);
        if (s != NULL && s[0] != '\0') {
            spoof_vk_vendor = (uint32_t) vendorId;
            spoof_vk_device = (uint32_t) deviceId;
            strncpy(spoof_vk_name, s, sizeof(spoof_vk_name) - 1);
            has_spoofed_vk = 1;
            should_check_vk = 1;
        }
        if (s != NULL) (*env)->ReleaseStringUTFChars(env, deviceName, s);
    }
    pthread_mutex_unlock(&prop_lock);
    if (should_check_vk && !vk_module_hooked) {
        void *vk_already = dlopen("libvulkan.so", RTLD_NOLOAD);
        if (vk_already != NULL) {
            hook_vulkan_handle(vk_already);
        }
    }
}

JNIEXPORT void JNICALL
Java_com_walter_claudewilson_hook_NativeHooks_configureGles(JNIEnv *env, jclass clazz,
                                                            jstring glVendor,
                                                            jstring glRenderer) {
    (void) clazz;
    int should_check_gl = 0;
    pthread_mutex_lock(&prop_lock);
    has_spoofed_gles = 0;
    memset(spoof_gl_vendor, 0, sizeof(spoof_gl_vendor));
    memset(spoof_gl_renderer, 0, sizeof(spoof_gl_renderer));
    if (glRenderer != NULL) {
        const char *sr = (*env)->GetStringUTFChars(env, glRenderer, NULL);
        if (sr != NULL && sr[0] != '\0') {
            strncpy(spoof_gl_renderer, sr, sizeof(spoof_gl_renderer) - 1);
            has_spoofed_gles = 1;
            should_check_gl = 1;
        }
        if (sr != NULL) (*env)->ReleaseStringUTFChars(env, glRenderer, sr);
    }
    if (glVendor != NULL) {
        const char *sv = (*env)->GetStringUTFChars(env, glVendor, NULL);
        if (sv != NULL && sv[0] != '\0') {
            strncpy(spoof_gl_vendor, sv, sizeof(spoof_gl_vendor) - 1);
        }
        if (sv != NULL) (*env)->ReleaseStringUTFChars(env, glVendor, sv);
    }
    pthread_mutex_unlock(&prop_lock);
    if (should_check_gl && !gles_module_hooked) {
        void *gl_already = dlopen("libGLESv2.so", RTLD_NOLOAD);
        if (gl_already != NULL) {
            hook_gles_handle(gl_already);
        }
    }
}

JNIEXPORT void JNICALL
Java_com_walter_claudewilson_hook_NativeHooks_configureCpuFreqs(
        JNIEnv *env, jclass clazz, jintArray freqs) {
    (void) clazz;
    pthread_mutex_lock(&prop_lock);
    spoof_cpu_freq_count = 0;
    memset(spoof_cpu_freqs, 0, sizeof(spoof_cpu_freqs));
    if (freqs != NULL) {
        jsize n = (*env)->GetArrayLength(env, freqs);
        if (n > 16) n = 16;
        if (n > 0) {
            jint *elems = (*env)->GetIntArrayElements(env, freqs, NULL);
            if (elems != NULL) {
                for (jsize i = 0; i < n; i++) {
                    spoof_cpu_freqs[i] = (int) elems[i];
                }
                spoof_cpu_freq_count = (int) n;
                (*env)->ReleaseIntArrayElements(env, freqs, elems, JNI_ABORT);
            }
        }
    }
    pthread_mutex_unlock(&prop_lock);
}

JNIEXPORT jboolean JNICALL
Java_com_walter_claudewilson_hook_NativeHooks_ready(JNIEnv *env, jclass clazz) {
    (void) env;
    (void) clazz;
    return native_ready ? JNI_TRUE : JNI_FALSE;
}

__attribute__((visibility("default"), used))
NativeOnModuleLoaded native_init(const NativeAPIEntries *entries) {
    if (entries == NULL || entries->hook_func == NULL) return NULL;
    hook_func = entries->hook_func;

    void *target = dlsym(RTLD_DEFAULT, "open");
    if (target != NULL) hook_func(target, (void *) cw_open, (void **) &orig_open);
    target = dlsym(RTLD_DEFAULT, "openat");
    if (target != NULL) hook_func(target, (void *) cw_openat, (void **) &orig_openat);
    target = dlsym(RTLD_DEFAULT, "fstatat");
    if (target != NULL) hook_func(target, (void *) cw_fstatat, (void **) &orig_fstatat);
    target = dlsym(RTLD_DEFAULT, "faccessat");
    if (target != NULL) hook_func(target, (void *) cw_faccessat, (void **) &orig_faccessat);
    target = dlsym(RTLD_DEFAULT, "fopen");
    if (target != NULL) hook_func(target, (void *) cw_fopen, (void **) &orig_fopen);
    target = dlsym(RTLD_DEFAULT, "__system_property_get");
    if (target != NULL) hook_func(target, (void *) cw_property_get,
                                  (void **) &orig_property_get);
    target = dlsym(RTLD_DEFAULT, "__system_property_find");
    if (target != NULL) hook_func(target, (void *) cw_property_find,
                                  (void **) &orig_property_find);
    target = dlsym(RTLD_DEFAULT, "__system_property_read");
    if (target != NULL) hook_func(target, (void *) cw_property_read,
                                  (void **) &orig_property_read);
    target = dlsym(RTLD_DEFAULT, "__system_property_read_callback");
    if (target != NULL) hook_func(target, (void *) cw_property_read_callback,
                                  (void **) &orig_property_read_callback);
    target = dlsym(RTLD_DEFAULT, "dl_iterate_phdr");
    if (target != NULL) hook_func(target, (void *) cw_dl_iterate_phdr,
                                  (void **) &orig_dl_iterate_phdr);
    target = dlsym(RTLD_DEFAULT, "getifaddrs");
    if (target != NULL) hook_func(target, (void *) cw_getifaddrs,
                                  (void **) &orig_getifaddrs);
    target = dlsym(RTLD_DEFAULT, "getsockopt");
    if (target != NULL) hook_func(target, (void *) cw_getsockopt,
                                  (void **) &orig_getsockopt);
    target = dlsym(RTLD_DEFAULT, "uname");
    if (target != NULL) hook_func(target, (void *) cw_uname,
                                  (void **) &orig_uname);
    /* NEVER call dlopen() inside native_init(): Vector/LSPosed holds its non-recursive
     * dlopen hook mutex while invoking native_init(), so re-entering dlopen() deadlocks
     * the target main thread on startup. Already-loaded libvulkan.so is hooked later in
     * NativeHooks.configureVulkan() after System.loadLibrary() returns. */
    return cw_on_module_loaded;
}
