#include "media_fuse_hook.hpp"
#include "media_fuse_protocol.hpp"
#include "media_scope_shm.hpp"
#include "uid_notification.hpp"

#include <android/dlext.h>
#include <android/log.h>
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <linux/fuse.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace {

constexpr const char* kTag = "HMA-MediaFUSE";

using ReadFn = ssize_t (*)(int, void*, size_t);
using WriteFn = ssize_t (*)(int, const void*, size_t);
using WritevFn = ssize_t (*)(int, const struct iovec*, int);
using CloseFn = int (*)(int);
using IoctlFn = int (*)(int, int, ...);
using DlopenExtFn = void* (*)(const char*, int, const android_dlextinfo*);
using DlopenFn = void* (*)(const char*, int);

struct PolicyAdapter {
    hma_uid::media_shm::ShmReader* reader;
    bool is_hidden(uint32_t uid, const char* name, size_t len) const noexcept {
        return reader && reader->is_hidden(uid, name, len);
    }
    bool has_rules_for(uint32_t uid) const noexcept {
        return reader && reader->has_rules_for(uid);
    }
};

hma_uid::media_shm::ShmReader g_shm_reader;
hma_uid::media_fuse::FuseMediaFilter<PolicyAdapter> g_filter{PolicyAdapter{&g_shm_reader}};

std::atomic<bool> g_fuse_patched{false};
std::mutex g_fd_mu;
// fd -> true (is /dev/fuse), false (non-fuse)
std::unordered_map<int, bool> g_fd_cache;

ReadFn g_orig_read = nullptr;
WriteFn g_orig_write = nullptr;
WritevFn g_orig_writev = nullptr;
CloseFn g_orig_close = nullptr;
IoctlFn g_orig_ioctl = nullptr;
DlopenExtFn g_orig_android_dlopen_ext = nullptr;
DlopenFn g_orig_dlopen = nullptr;

bool check_is_fuse_fd(int fd) noexcept {
    if (fd < 0) return false;
    {
        std::lock_guard<std::mutex> lock(g_fd_mu);
        auto it = g_fd_cache.find(fd);
        if (it != g_fd_cache.end()) return it->second;
    }
    char link_path[64];
    char target[128]{};
    snprintf(link_path, sizeof(link_path), "/proc/self/fd/%d", fd);
    const ssize_t n = readlink(link_path, target, sizeof(target) - 1);
    const bool is_fuse = (n == 9 && memcmp(target, "/dev/fuse", 9) == 0);
    {
        std::lock_guard<std::mutex> lock(g_fd_mu);
        if (g_fd_cache.size() > 1024) g_fd_cache.clear();
        g_fd_cache[fd] = is_fuse;
    }
    return is_fuse;
}

void mark_fuse_fd(int fd) noexcept {
    if (fd < 0) return;
    std::lock_guard<std::mutex> lock(g_fd_mu);
    if (g_fd_cache.size() > 1024) g_fd_cache.clear();
    g_fd_cache[fd] = true;
}

void forget_fd(int fd) noexcept {
    if (fd < 0) return;
    std::lock_guard<std::mutex> lock(g_fd_mu);
    g_fd_cache.erase(fd);
}

void reply_fuse_error(int fd, uint64_t unique, int32_t positive_errno) noexcept {
    fuse_out_header out{};
    out.len = sizeof(out);
    out.error = -positive_errno;
    out.unique = unique;
    WriteFn w = g_orig_write ? g_orig_write : ::write;
    ssize_t rc;
    do { rc = w(fd, &out, sizeof(out)); } while (rc < 0 && errno == EINTR);
}

ssize_t hooked_read(int fd, void* buf, size_t count) {
    ReadFn r = g_orig_read ? g_orig_read : ::read;
    if (!g_shm_reader.attached() || !check_is_fuse_fd(fd)) {
        return r(fd, buf, count);
    }

    if (const size_t synth = g_filter.pop_synthetic_forget(buf, count); synth > 0) {
        return static_cast<ssize_t>(synth);
    }

    for (;;) {
        const ssize_t n = r(fd, buf, count);
        if (n <= 0) return n;
        const auto dec = g_filter.on_request(buf, static_cast<size_t>(n));
        if (!dec.synth_error) return n;
        reply_fuse_error(fd, dec.unique, dec.error_code);
        if (const size_t synth = g_filter.pop_synthetic_forget(buf, count); synth > 0) {
            return static_cast<ssize_t>(synth);
        }
    }
}

ssize_t hooked_writev(int fd, const struct iovec* iov, int iovcnt) {
    WritevFn wv = g_orig_writev ? g_orig_writev : ::writev;
    if (!g_shm_reader.attached() || !iov || iovcnt <= 0 || !check_is_fuse_fd(fd)) {
        return wv(fd, iov, iovcnt);
    }

    size_t total = 0;
    for (int i = 0; i < iovcnt; ++i) total += iov[i].iov_len;
    if (total < sizeof(fuse_out_header) || total > 131072u) {
        return wv(fd, iov, iovcnt);
    }

    // Fast path: if only one iovec, inspect directly without copying unless rewritten.
    std::vector<uint8_t> linear;
    const uint8_t* ptr = nullptr;
    if (iovcnt == 1) {
        ptr = static_cast<const uint8_t*>(iov[0].iov_base);
    } else {
        linear.resize(total);
        size_t off = 0;
        for (int i = 0; i < iovcnt; ++i) {
            if (iov[i].iov_len > 0 && iov[i].iov_base) {
                memcpy(linear.data() + off, iov[i].iov_base, iov[i].iov_len);
                off += iov[i].iov_len;
            }
        }
        ptr = linear.data();
    }

    std::vector<uint8_t> rewritten;
    if (!g_filter.on_reply(ptr, total, rewritten)) {
        return wv(fd, iov, iovcnt);
    }

    iovec mod{rewritten.data(), rewritten.size()};
    const ssize_t rc = wv(fd, &mod, 1);
    // libfuse expects the return value to match the original byte count it asked to write.
    return (rc == static_cast<ssize_t>(rewritten.size())) ? static_cast<ssize_t>(total) : rc;
}

ssize_t hooked_write(int fd, const void* buf, size_t count) {
    WriteFn w = g_orig_write ? g_orig_write : ::write;
    if (!g_shm_reader.attached() || !buf || count < sizeof(fuse_out_header) || count > 131072u || !check_is_fuse_fd(fd)) {
        return w(fd, buf, count);
    }
    std::vector<uint8_t> rewritten;
    if (!g_filter.on_reply(static_cast<const uint8_t*>(buf), count, rewritten)) {
        return w(fd, buf, count);
    }
    const ssize_t rc = w(fd, rewritten.data(), rewritten.size());
    return (rc == static_cast<ssize_t>(rewritten.size())) ? static_cast<ssize_t>(count) : rc;
}

int hooked_close(int fd) {
    forget_fd(fd);
    CloseFn c = g_orig_close ? g_orig_close : ::close;
    return c(fd);
}

int hooked_ioctl(int fd, int request, ...) {
    va_list ap;
    va_start(ap, request);
    void* arg = va_arg(ap, void*);
    va_end(ap);
    const int rc = g_orig_ioctl ? g_orig_ioctl(fd, request, arg) : ::ioctl(fd, request, arg);
#ifdef FUSE_DEV_IOC_CLONE
    if (rc == 0 && static_cast<unsigned long>(request) == static_cast<unsigned long>(FUSE_DEV_IOC_CLONE)) {
        mark_fuse_fd(fd);
    }
#endif
    return rc;
}

// Self-contained ELF64 GOT/PLT patcher restricted strictly to libfuse_jni.so.
struct GotTarget {
    const char* name;
    void* replacement;
    void** original_out;
};

bool replace_got_slot(void** slot, void* replacement, void** original_out) noexcept {
    const long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) return false;
    const uintptr_t addr = reinterpret_cast<uintptr_t>(slot);
    const uintptr_t page = addr & ~(static_cast<uintptr_t>(page_size) - 1u);
    if (mprotect(reinterpret_cast<void*>(page), static_cast<size_t>(page_size), PROT_READ | PROT_WRITE) != 0) {
        return false;
    }
    if (original_out && *original_out == nullptr) {
        *original_out = *slot;
    }
    __atomic_store_n(slot, replacement, __ATOMIC_RELEASE);
    mprotect(reinterpret_cast<void*>(page), static_cast<size_t>(page_size), PROT_READ);
    return true;
}

int patch_libfuse_callback(struct dl_phdr_info* info, size_t, void* data) {
    if (!info || !info->dlpi_name || !strstr(info->dlpi_name, "libfuse_jni.so")) return 0;

    const ElfW(Addr) base = info->dlpi_addr;
    const ElfW(Dyn)* dyn = nullptr;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dyn = reinterpret_cast<const ElfW(Dyn)*>(base + info->dlpi_phdr[i].p_vaddr);
            break;
        }
    }
    if (!dyn) return 0;

    const ElfW(Sym)* symtab = nullptr;
    const char* strtab = nullptr;
    const ElfW(Rela)* jmprel = nullptr;
    size_t jmprel_sz = 0;
    const ElfW(Rela)* rela = nullptr;
    size_t rela_sz = 0;

    for (const ElfW(Dyn)* d = dyn; d->d_tag != DT_NULL; ++d) {
        switch (d->d_tag) {
            case DT_SYMTAB: symtab = reinterpret_cast<const ElfW(Sym)*>(base + d->d_un.d_ptr); break;
            case DT_STRTAB: strtab = reinterpret_cast<const char*>(base + d->d_un.d_ptr); break;
            case DT_JMPREL: jmprel = reinterpret_cast<const ElfW(Rela)*>(base + d->d_un.d_ptr); break;
            case DT_PLTRELSZ: jmprel_sz = d->d_un.d_val; break;
            case DT_RELA: rela = reinterpret_cast<const ElfW(Rela)*>(base + d->d_un.d_ptr); break;
            case DT_RELASZ: rela_sz = d->d_un.d_val; break;
            default: break;
        }
    }
    if (!symtab || !strtab) return 0;

    GotTarget targets[] = {
        {"read", reinterpret_cast<void*>(hooked_read), reinterpret_cast<void**>(&g_orig_read)},
        {"writev", reinterpret_cast<void*>(hooked_writev), reinterpret_cast<void**>(&g_orig_writev)},
        {"write", reinterpret_cast<void*>(hooked_write), reinterpret_cast<void**>(&g_orig_write)},
        {"close", reinterpret_cast<void*>(hooked_close), reinterpret_cast<void**>(&g_orig_close)},
        {"ioctl", reinterpret_cast<void*>(hooked_ioctl), reinterpret_cast<void**>(&g_orig_ioctl)},
    };

    int patched = 0;
    auto scan_table = [&](const ElfW(Rela)* table, size_t bytes) {
        if (!table || bytes == 0) return;
        const size_t count = bytes / sizeof(ElfW(Rela));
        for (size_t i = 0; i < count; ++i) {
            const uint32_t sym_idx = ELF64_R_SYM(table[i].r_info);
            const uint32_t rtype = ELF64_R_TYPE(table[i].r_info);
#if defined(__aarch64__)
            if (rtype != R_AARCH64_JUMP_SLOT && rtype != R_AARCH64_GLOB_DAT) continue;
#endif
            const char* name = strtab + symtab[sym_idx].st_name;
            for (auto& t : targets) {
                if (strcmp(name, t.name) == 0) {
                    auto** slot = reinterpret_cast<void**>(base + table[i].r_offset);
                    if (replace_got_slot(slot, t.replacement, t.original_out)) {
                        ++patched;
                    }
                    break;
                }
            }
        }
    };

    scan_table(jmprel, jmprel_sz);
    scan_table(rela, rela_sz);
    *static_cast<int*>(data) = patched;
    return 1; // found libfuse_jni.so
}

void try_patch_libfuse() noexcept {
    if (g_fuse_patched.load(std::memory_order_acquire)) return;
    int patched = 0;
    dl_iterate_phdr(patch_libfuse_callback, &patched);
    if (patched > 0) {
        g_fuse_patched.store(true, std::memory_order_release);
        __android_log_print(ANDROID_LOG_INFO, kTag,
            "Patched %d PLT/GOT entries in libfuse_jni.so for Android/media hiding", patched);
    }
}

void* hooked_android_dlopen_ext(const char* filename, int flag, const android_dlextinfo* extinfo) {
    void* handle = g_orig_android_dlopen_ext
        ? g_orig_android_dlopen_ext(filename, flag, extinfo)
        : nullptr;
    if (handle && filename && strstr(filename, "libfuse_jni.so")) {
        try_patch_libfuse();
    }
    return handle;
}

void* hooked_dlopen(const char* filename, int flag) {
    void* handle = g_orig_dlopen ? g_orig_dlopen(filename, flag) : nullptr;
    if (handle && filename && strstr(filename, "libfuse_jni.so")) {
        try_patch_libfuse();
    }
    return handle;
}

struct FindLibCtx {
    const char* needle;
    struct stat st{};
    bool found = false;
};

int find_lib_cb(struct dl_phdr_info* info, size_t, void* data) {
    auto* ctx = static_cast<FindLibCtx*>(data);
    if (!info || !info->dlpi_name || !strstr(info->dlpi_name, ctx->needle)) return 0;
    if (stat(info->dlpi_name, &ctx->st) == 0) {
        ctx->found = true;
        return 1;
    }
    return 0;
}

} // namespace

bool HmaMediaFuseHook::isMediaProviderPackage(const char* package_name) noexcept {
    if (!package_name) return false;
    return strcmp(package_name, "com.android.providers.media.module") == 0 ||
           strcmp(package_name, "com.google.android.providers.media.module") == 0 ||
           strcmp(package_name, "com.android.providers.media") == 0;
}

void HmaMediaFuseHook::prepare(zygisk::Api* api, const char* package_name) noexcept {
    if (!api || !isMediaProviderPackage(package_name)) return;
    try {
        int sock = api->connectCompanion();
        if (sock < 0) return;

        hma_uid::notification::Hello hello{
            hma_uid::notification::kVersionMediaShm,
            static_cast<uint32_t>(getpid()),
            static_cast<uint32_t>(gettid()),
            0u,
            0u,
        };
        int memfd = -1;
        if (hma_uid::notification::transfer(sock, &hello, sizeof(hello), true)) {
            memfd = hma_uid::media_shm::recv_shm_fd(sock);
        }
        close(sock);
        if (memfd < 0) return;

        void* mapping = mmap(nullptr, hma_uid::media_shm::kShmTotalBytes, PROT_READ, MAP_SHARED, memfd, 0);
        close(memfd);
        if (mapping == MAP_FAILED) return;

        g_shm_reader.attach(mapping);

        // Hook android_dlopen_ext / dlopen in libnativeloader.so so we catch libfuse_jni.so load.
        FindLibCtx nl{"libnativeloader.so"};
        dl_iterate_phdr(find_lib_cb, &nl);
        if (nl.found) {
            api->pltHookRegister(nl.st.st_dev, nl.st.st_ino, "android_dlopen_ext",
                reinterpret_cast<void*>(hooked_android_dlopen_ext),
                reinterpret_cast<void**>(&g_orig_android_dlopen_ext));
            api->pltHookRegister(nl.st.st_dev, nl.st.st_ino, "dlopen",
                reinterpret_cast<void*>(hooked_dlopen),
                reinterpret_cast<void**>(&g_orig_dlopen));
            if (api->pltHookCommit() && (g_orig_android_dlopen_ext || g_orig_dlopen)) {
                active_ = true;
                __android_log_print(ANDROID_LOG_INFO, kTag,
                    "Armed libnativeloader hook for %s (shared memfd mapped)", package_name);
            }
        }
        if (!active_) {
            munmap(mapping, hma_uid::media_shm::kShmTotalBytes);
            g_shm_reader.attach(nullptr);
        }
    } catch (...) {
        active_ = false;
    }
}

void HmaMediaFuseHook::postSpecialize() noexcept {
    if (active_) {
        try_patch_libfuse();
    }
}
